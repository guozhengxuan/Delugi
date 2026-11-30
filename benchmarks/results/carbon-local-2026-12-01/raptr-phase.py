"""Audit native Raptr's two payload paths from existing, unmodified trace archives."""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
from statistics import mean
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from raptr_latency_decomposition import analyze, batch_key

MATRIX = ROOT / "benchmarks/results/timing-controlled-2026-10-13.json"
PIN = "a4c98047cf8aeae3571168d02fb7e343140d2948"
COUNTERS = {
    "quorum_store_batch_to_pull": "creation_to_proofless_pull",
    "quorum_store_batch_insert_to_pull": "queue_insert_to_proofless_pull",
    "quorum_store_pos_to_pull": "proof_insert_to_proof_pull",
    "quorum_store_batch_to_PoS_duration": "local_proof_formation",
}
GHIST = re.compile(r'^(\w+)_(sum|count)(?:\{bucket="[0-9]+"\})? ([0-9.eE+\-]+)$')


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixed_link_trials():
    matrix = read(MATRIX)
    out = []
    for trial in matrix["trials"]:
        if trial["protocol"] != "raptr":
            continue
        path = ROOT / trial["manifest"]["path"]
        manifest = read(path)
        assert digest(path) == trial["manifest"]["sha256"]
        assert trial["status"] == "passed" and manifest["source_commit"] == PIN
        timing = trial["timing"]
        assert (timing["one_way_network_delay_ms"], timing["bound_ms"]) == (10, 100)
        counts = Counter()
        hashes = {}
        for stage, sign in (("start", -1), ("end", 1)):
            for host in range(4):
                metric = path.parent / f"metrics-{stage}-{host}.prom"
                hashes[metric.name] = digest(metric)
                for line in metric.read_text().splitlines():
                    m = GHIST.fullmatch(line)
                    if m and (m[1] in COUNTERS or m[1] == "num_inline_batches_in_block_proposal"):
                        counts[m[1], m[2]] += sign * float(m[3])
        assert counts["num_inline_batches_in_block_proposal", "sum"] == 0
        spans = {}
        for metric, label in COUNTERS.items():
            n = int(counts[metric, "count"])
            assert n > 0
            spans[label] = {"count": n, "mean_ms": round(1000 * counts[metric, "sum"] / n, 4)}
        out.append({"trial": trial["label"], "rate_tps": trial["rate"], "repeat": trial["repeat"],
                    "manifest": str(path.relative_to(ROOT)), "manifest_sha256": digest(path),
                    "metric_sha256": hashes, "inline_batches_returned": 0, "spans": spans})
    assert len(out) == 6
    return {"source_commit": PIN, "matrix_sha256": digest(MATRIX),
            "added_one_way_ms": 10, "bound_ms": 100, "ingress_batch_ms": 100,
            "median_added_rtt_ms_before_after": [
                matrix[k]["median_added_rtt_ms"] for k in ("calibration_before", "calibration_after")
            ], "trials": out}


def stats(values):
    return {k: round(f(values), 4) for k, f in (("min", min), ("mean", mean), ("max", max))}


def native_selections(root, same_host):
    result_path = root / ("manifest.json" if (root / "manifest.json").exists() else "result.json")
    result = read(result_path)
    assert result["status"] == "completed" and result["correct_replicas"] == list(range(4))
    signed = analyze(root / "config.json", root / "replicas", list(range(4)),
                     authentication=result["authentication"])
    sent, queue, pull, selected = {}, {}, {}, defaultdict(list)
    emitted = {}
    hashes = {}
    for host in range(4):
        path = root / f"replicas/node-{host}/latency-trace.json"
        trace = read(path)
        assert trace["dropped"] == 0 and trace["clock"] == "CLOCK_MONOTONIC"
        hashes[str(path.relative_to(root))] = digest(path)
        for e in trace["events"]:
            kind, tick = e["event"], e["at_us"]
            if kind == "batch_broadcast":
                key = batch_key(e["batch"])
                assert key not in sent
                sent[key] = host, tick
            elif kind == "batch_queued":
                queue.setdefault((host, batch_key(e["batch"])), e)
            elif kind == "proposal_pull_started":
                pull[host, e["round"]] = e["minimum_batch_age_us"]
            elif kind == "proposal_payload_selected":
                for index, batch in enumerate(e["batches"]):
                    selected[batch_key(batch)].append((host, e["round"], index < e["proof_count"]))
            elif kind == "proposal_emitted":
                emitted[host, e["round"]] = tick

    groups = defaultdict(list)
    assert sent.keys() == selected.keys()
    for key, (origin, broadcast) in sent.items():
        # Local replica clocks share CLOCK_MONOTONIC. On the WAN, require
        # unique emitted membership so first inclusion doesn't depend on UTC.
        choices = [p for p in selected[key] if (p[0], p[1]) in emitted]
        assert choices and (same_host or len(choices) == 1)
        leader, round_, is_proof = min(choices, key=lambda item: emitted[item[:2]])
        gate = pull[leader, round_]
        assert gate == 30_000
        q = queue[origin, key]
        # Translate the origin's wall-clock age at its local queue observation
        # back to its own broadcast tick; both monotonic ticks share one clock.
        age = q["observer_wall_us"] - q["creation_wall_us"] - (q["at_us"] - broadcast)
        assert age >= 0
        row = {"key": list(key), "origin": origin, "proposer": leader, "round": round_,
               "estimated_age_at_broadcast_ms": age / 1000}
        if not is_proof:
            row["equal_clock_remaining_age_at_broadcast_ms"] = max(0, gate - age) / 1000
        if same_host or leader == origin:
            row["broadcast_to_emission_ms"] = (emitted[leader, round_] - broadcast) / 1000
            assert row["broadcast_to_emission_ms"] >= 0
        groups["certified" if is_proof else "optimistic"].append(row)

    summary = {}
    for mode, rows in groups.items():
        comparable = [r for r in rows if "broadcast_to_emission_ms" in r]
        segment = {"unique_batches": len(rows),
                   "estimated_origin_age_at_broadcast_ms": stats([r["estimated_age_at_broadcast_ms"] for r in rows]),
                   "comparable_clock_batches": len(comparable)}
        if comparable:
            segment["comparable_clock_broadcast_to_first_emission_ms"] = stats(
                [r["broadcast_to_emission_ms"] for r in comparable])
            segment["fastest_comparable_batch"] = min(comparable, key=lambda r: r["broadcast_to_emission_ms"])
        if mode == "optimistic":
            segment["equal_clock_remaining_age_at_broadcast_ms"] = stats(
                [r["equal_clock_remaining_age_at_broadcast_ms"] for r in rows])
        summary[mode] = segment
    return {"archive": str(root.relative_to(ROOT)), "result_sha256": digest(result_path),
            "trace_sha256": hashes, "configuration_sha256": signed["configuration_sha256"],
            "verified_timed_requests": signed["covered"], "one_physical_clock": same_host,
            "recorded_minimum_optimistic_age_ms": 30, "modes": summary}


if __name__ == "__main__":
    local = ROOT / "results/local/carbon-20261201/raptr-healthy"
    wan = ROOT / "benchmark/.state/runs/delta-wan-20261118/trials/9b65f5c790b85b8186317c0f"
    data = {"native_fixed_link": fixed_link_trials(), "native_loopback_unshaped": native_selections(local, True),
            "native_wan": native_selections(wan, False)}
    (HERE / "raptr-phase.json").write_text(json.dumps(data, indent=2) + "\n")

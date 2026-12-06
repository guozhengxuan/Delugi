"""Audit the physical Delugi frame sequences, local mailboxes and window counters."""
import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
from statistics import mean


def summary(samples):
    values = sorted(samples)
    if not values:
        return {"count": 0}
    return {"count": len(values), "mean": mean(values), "min": values[0],
            **{f"p{p}": values[math.ceil(p / 100 * len(values)) - 1] for p in (50, 95, 99)},
            "max": values[-1]}


def analyze(trial, matrix):
    snapshots = json.loads((trial / "snapshots.json").read_text())
    result = json.loads((trial / "result.json").read_text())
    peers = [peer for s in snapshots.values() for peer in s["transport"]["peers"].values()]
    counters = {key: sum(p[key] for p in peers) for key in (
        "connection_failures", "retries", "ack_failures", "write_failures", "incoming_errors",
        "duplicate_frames", "partial_frame_bytes_written")}
    counters.update({key: sum(s["transport"][key] for s in snapshots.values()) for key in (
        "queue_full_failures", "deferred_accepts", "resource_exhaustions", "rejected_frames")})
    out = {"window_bytes": result["observer_window_metrics"]["written_categories"],
           "nominal_mbit_per_s_per_host": result["network_shaping"]["settings"]["rate_mbps"],
           "egress_scope": result["network_shaping"]["bandwidth_scope"],
           "window_seconds": result["observer_window_metrics"]["measurement_seconds"],
           "hottest_node_window_bytes": result["observer_window_metrics"]["hottest_replica_written_bytes"],
           "trial_transport_event_counts": counters,
           "max_peer_inflight_frames": max(p["maximum_inflight_frames"] for p in peers),
           "max_peer_inflight_bytes": max(p["maximum_inflight_bytes"] for p in peers),
           "max_peer_retained_bytes": max(p["maximum_retained_outbound_bytes"] for p in peers),
           "max_peer_deferred_frames": max(p["maximum_deferred_frames"] for p in peers)}
    # Framing length is independently recoverable on each link before aggregation.
    overhead = set()
    for p in peers:
        for layer in p["layers"].values():
            assert layer["enqueued_frames"] == layer["full_frames_written"] == layer["acknowledged_frames"]
            framing = layer["data_bytes_written"] - layer["payload_bytes_written"]
            assert framing % layer["full_frames_written"] == 0
            overhead.add(framing // layer["full_frames_written"])
    assert len(overhead) == 1
    framing = overhead.pop()
    enqueues, incoming, preceding = {}, {}, defaultdict(list)
    preceding_obs = {}
    wire_batches = Counter()
    queues = defaultdict(list)
    for replica in sorted(map(int, snapshots)):
        trace = json.loads((trial / "causal-traces" / f"replica-{replica}.json").read_text())
        assert not trace["dropped"] and not trace["run_error"]
        sends = {}
        for e in trace["events"]:
            kind, d = e["event"], e["detail"]
            if kind in ("transport_enqueue", "transport_deferred_accept"):
                key = d["peer"], d["sequence"]
                if d["kind"] == "BATCH":
                    assert key not in sends
                    wire_batches[d["payload_bytes"] + framing] += 1
                sends[key] = d["kind"]
                if d["kind"] in ("REPORT", "OBS"):
                    r = (replica, d["peer"], d["kind"], e["round"])
                    assert r not in enqueues
                    enqueues[r] = (key, e["start_us"])
            if kind == "dispatch" and d["kind"] in ("REPORT", "OBS"):
                r = (d["peer"], replica, d["kind"], e["round"])
                assert r not in incoming
                incoming[r] = d["mailbox_us"]
                queues[d["kind"]].append(e["at_us"] - d["mailbox_us"])
        for key, ((dest, sequence), _) in enqueues.items():
            source, _, kind, _ = key
            if source != replica:
                continue
            count = 0
            while sends.get((dest, sequence - count - 1)) == "BATCH":
                count += 1
            preceding[kind].append(count)
            if kind == "OBS":
                preceding_obs[key] = count
    expected = sum(s["protocol_by_kind"]["BATCH"]["messages"] for s in snapshots.values())
    assert sum(wire_batches.values()) == expected   # Every BATCH is traced regardless of stride.
    reciprocal = {(r["from"], r["to"]): r["median_ms"] for r in matrix["directed_rtt"]}
    excess_us, in_window, rtt_by_link = [], [], defaultdict(list)
    window_by_bulk = defaultdict(list)
    for (leader, peer, kind, rnd), (_, start) in enqueues.items():
        if kind != "REPORT":
            continue
        arrive = incoming.get((peer, leader, "OBS", rnd))
        if arrive is None:
            continue
        actual = arrive - start  # The two readings use the same leader's clock.
        assert actual >= 0
        excess = actual - 500 * (reciprocal[leader, peer] + reciprocal[peer, leader])
        excess_us.append(excess)
        rtt_by_link[leader, peer].append(actual)
        window = snapshots[str(leader)]["load"]
        if window["window_start_elapsed_us"] <= start < window["window_end_elapsed_us"]:
            in_window.append(excess)
            # The producer and receiver use different clocks. Classify only by
            # the authenticated sequence number of the OBS on its sender.
            obs = (peer, leader, "OBS", rnd)
            if obs in enqueues:
                window_by_bulk[preceding_obs[obs] > 0].append(excess)
    out.update({
        "frame_overhead_bytes": framing, "batch_wire_size_counts": dict(wire_batches),
        "consecutive_batch_predecessors": {k: dict(Counter(v)) for k, v in preceding.items()},
        "mailbox_to_dispatch_us": {k: summary(v) for k, v in queues.items()},
        "matched_report_enqueue_start_to_obs_mailbox_minus_reference_rtt_us": summary(excess_us),
        "in_window_report_to_obs_minus_reference_rtt_us": summary(in_window),
        "in_window_rtt_excess_us_by_immediately_preceding_batch": {
            str(k): summary(v) for k, v in window_by_bulk.items()
        },
        "by_link_round_trip_us": {f"{i}->{j}": summary(v) for (i, j), v in sorted(rtt_by_link.items())},
    })
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trial", type=Path, required=True)
    parser.add_argument("--matrix", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = analyze(args.trial, json.loads(args.matrix.read_text()))
    args.output.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")

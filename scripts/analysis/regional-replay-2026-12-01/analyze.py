"""Recompute the paired local matrix replay from native signed output and message timestamps."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
import hashlib
import json
from pathlib import Path
from statistics import fmean, median
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import phase_delta_comparison as phase
import wan_delta_utc as wan
from campaign_execute import metrics as run_metrics
from latency_decomposition import analyze as delugi_stages
from raptr_latency_decomposition import analyze as raptr_stages


def read(path):
    return json.loads(path.read_bytes())


def save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def source_root(raw, protocol, case):
    root = raw / f"{protocol}-{case}"
    return root / "trial" if protocol == "delugi" else root


def native_result(root):
    path = root / "result.json"
    return path if path.exists() else root / "manifest.json"


class ClockProbe:
    """Empirical difference between host CLOCK_MONOTONIC and Rust Instant on Darwin."""
    def __init__(self, path):
        self.rows = []
        for l in path.read_text().splitlines():
            wall, before, elapsed, after = (int(x) for x in l.split())
            phase.require(before <= after and (not self.rows or before > self.rows[-1][1]), "nonmonotonic clock probe")
            self.rows.append((wall / 1000, before / 1000, elapsed / 1000, after / 1000))
        self.ts = [r[1] for r in self.rows]

    def window(self, start, end):
        left = bisect_right(self.ts, start) - 1
        right = bisect_right(self.ts, end)
        phase.require(0 <= left < right < len(self.rows), "local host clock probes do not bracket the trace")
        rows = self.rows[left:right+1]
        deltas = [b[1] - a[1] for a, b in zip(rows, rows[1:])]
        max_gap = max(deltas)
        phase.require(max_gap < 3_000_000, "gap in clock monitoring")
        lows = [r[1] - r[2] - 1 for r in rows]
        highs = [r[3] - r[2] + 1 for r in rows]
        centers = [(lo + hi) / 2 for lo, hi in zip(lows, highs)]
        # At most half one sample interval from a probe, on both sides of the
        # difference. 500 ppm is a conditional maximum clock-rate difference.
        span = max(highs) - min(lows)
        rate_allowance = max_gap * 500 / 1e6
        phase.require(all(abs(b-a) <= d * 500 / 1e6 + 5 for a, b, d in zip(centers, centers[1:], deltas)),
                      "observed sleep, clock step, or excessive relative drift")
        return {"samples": len(rows), "start_host_monotonic_us": rows[0][1],
                "end_host_monotonic_us": rows[-1][1], "max_gap_us": max_gap,
                "median_native_bracket_width_us": median(r[3] - r[1] for r in rows),
                "max_native_bracket_width_us": max(r[3] - r[1] for r in rows),
                "observed_offset_range_us": span, "maximum_assumed_rate_difference_ppm": 500,
                "between_probe_allowance_us": rate_allowance, "offset_change_bound_us": span + rate_allowance}


class LocalClock:
    def __init__(self, replica, anchor, diagnostics):
        self.replica = replica
        self.lo = self.hi = 0.0
        if anchor:
            self.lo = anchor["before_us"] - anchor["elapsed_us"] - 1
            self.hi = anchor["after_us"] - anchor["elapsed_us"] + 1
            margin = diagnostics["offset_change_bound_us"]
            self.lo -= margin
            self.hi += margin

    @lru_cache(maxsize=131072)
    def point(self, tick):
        # Native ticks have integer microsecond precision. For same-process
        # differences the common offset cancels in wan.elapsed().
        center = tick + (self.lo + self.hi + 1) / 2
        return wan.Point(self.replica, tick, wan.Span(tick+self.lo, center, tick+self.hi+1))


def local_mapping(root, probe):
    anchors, ends = [], []
    for i in range(4):
        path = root / f"causal-traces/replica-{i}.json"
        trace = read(path)
        anchor = trace["host_clock_anchor"]
        anchors.append(anchor)
        last = max(e.get("at_us", 0) for e in trace["events"])
        ends.append(anchor["after_us"] - anchor["elapsed_us"] + last)
    guard_us = 5000
    evidence = probe.window(min(a["before_us"] for a in anchors)-guard_us, max(ends)+guard_us)
    phase.require(evidence["offset_change_bound_us"]+4 <= guard_us, "clock coverage guard too small")
    return evidence | {"native_replica_anchors": anchors, "guard_us":guard_us}


def selected_observation_path(trial):
    # Identify the last mailbox arrival among the two remote signers of the
    # pool actually used. Join the REPORT to that signer and the matching OBS
    # by native frame sequence, member index, endpoints, opportunity and kind.
    arrivals = defaultdict(list)
    for (key, dest), when in trial.receives.items():
        if key[0] in ("REPORT", "OBS") and key in trial.sends:
            kind, src, dst, _, _, rnd = key
            phase.require(dest == dst, "incorrect message identity")
            arrivals[kind, rnd, src, dst].append((trial.sends[key][1], when))

    paths, ordered_signers = {}, {}
    for rnd, prop in trial.props.items():
        leader = prop["emit"].host
        signers = [o["signer"] for o in prop["input"]["pool"]]
        phase.require(leader in signers and len(set(signers)) == 3, "unexpected selected observation quorum")
        remote = [i for i in signers if i != leader]
        if any(len(arrivals["OBS", rnd, i, leader]) != 1 for i in remote):
            continue
        remote.sort(key=lambda i: arrivals["OBS", rnd, i, leader][0][1])
        first, last = remote
        ordered_signers[rnd] = [first, last]
        reports = arrivals["REPORT", rnd, leader, last]
        if len(reports) != 1:
            continue
        outgoing, received = reports[0]
        sent_back, back = arrivals["OBS", rnd, last, leader][0]
        first_at = arrivals["OBS", rnd, first, leader][0][1]
        lc, rc = trial.clocks[leader].point, trial.clocks[last].point
        paths[rnd] = {
            "report_to_first_selected_remote_obs_mailbox": wan.elapsed(prop["report"], lc(first_at)),
            "first_to_second_selected_remote_obs_mailbox": wan.elapsed(lc(first_at), lc(back)),
            "second_selected_remote_obs_mailbox_to_pool": wan.elapsed(lc(back), prop["pool"]),
            "report_to_last_witness_transport_enqueue": wan.elapsed(prop["report"], lc(outgoing)),
            "report_transport_enqueue_to_last_witness_mailbox": wan.elapsed(lc(outgoing), rc(received)),
            "last_witness_report_mailbox_to_obs_enqueue": wan.elapsed(rc(received), rc(sent_back)),
            "last_witness_obs_enqueue_to_leader_mailbox": wan.elapsed(rc(sent_back), lc(back))}
    return paths, ordered_signers


def native_summary(root, protocol, case):
    path = native_result(root)
    result = read(path)
    if protocol == "delugi":
        phase.require(result["status"] == "passed" and result["causal_trace"]["complete"]
                      and result["cohort_authentication"]["verified"]
                      and result["observer_receipt_authentication"]["verified"]
                      and result["agreement"]["all_correct_overlap_prefixes_verified"],
                      "Delugi workload, receipts, traces or correct-prefix check failed")
    else:
        phase.require(result["status"] == "completed" and result["authentication"]["native_output_overlapping_prefixes_agree"],
                      "Raptr signed result or overlapping prefix check failed")
    metrics = run_metrics(result, protocol)
    phase.require(metrics is not None, "missing authenticated finite workload")
    stages = (delugi_stages(root/"cohorts/index.json", root/"causal-traces")
              if protocol == "delugi" else
              raptr_stages(root/"config.json", root/"replicas", result["correct_replicas"],
                           authentication=result["authentication"]))
    phase.require(stages["covered"] == metrics["completed"] and stages["scheduled"] == metrics["scheduled"],
                  "stage coverage and workload receipt differ")
    summary = {"case":case, "protocol":protocol, "status":result["status"],
            "sha256":hashlib.sha256(path.read_bytes()).hexdigest(),
            **{k:metrics.get(k) for k in ("scheduled","admitted","completed","unfinished","goodput_tps",
                                         "p50_ms","p95_ms","p99_ms","traffic_measurement_written_bytes")},
            "mean_admission_to_output_ms":stages["mean_admission_to_append_ms"],
            "validated_origin_stages":stages["stages"], "covered":stages["covered"],
            "stage_exclusions":stages["excluded"], "p95_status":metrics["p95_status"]}
    if summary["unfinished"]:
        summary["censored_cohort_latency"] = result.get("reduction",result)["cohort"]["admission_to_output"]
    return summary


def healthy(root, protocol, probe):
    original, rows = (phase.delugi_trial(root) if protocol == "delugi" else phase.raptr_trial(root))
    phase.require(len(rows) == original["validation"]["covered"], "incomplete verified request membership")
    mapping = local_mapping(root, probe) if protocol == "delugi" else {"clock":"libc CLOCK_MONOTONIC on the common host"}
    trial = wan.Trial(root, protocol, [], rows,
                      clock_factory=lambda i, _, a: LocalClock(i, a, mapping))
    paths, signers = selected_observation_path(trial) if protocol == "delugi" else ({}, {})
    spans, counts = defaultdict(list), Counter()
    signer_counts = Counter()
    closure = []
    for row in rows:
        header, stages = trial.request(row)
        candidates = header["possible_rounds"]
        winner = header["winner_estimate"]
        counts["ambiguous_winner"] += len(candidates) > 1
        if protocol == "delugi" and all(r in paths for r in candidates):
            first, second = signers[winner]
            signer_counts[trial.props[winner]["emit"].host, first, second] += 1
            for name in paths[winner]:
                stages[name] = wan.envelope([paths[r][name] for r in candidates], paths[winner][name])
        if protocol == "raptr":
            mode = "proof" if tuple(row["batch"]) in trial.props[winner]["proof_keys"] else "optimistic"
            counts[mode] += 1
        for key, duration in stages.items():
            spans[key].append(duration)
        closure.append(abs(stages["admit_to_broadcast"].est + stages["broadcast_to_first_emission"].est +
                           stages["first_emission_to_output"].est - stages["admit_to_output"].est))
    phase.require(max(closure) < 5, "stage sum failed to close")
    links, missing, _ = trial.links()
    out = {"requests":len(rows), "workload":original["workload"], "map":mapping, "counts":dict(counts),
           "max_closure_error_us": max(closure), "stages":{k:wan.summarize(v) for k,v in spans.items()},
           "paired_message_legs":links, "unpaired_receives":missing,
           "paired_leg_count":sum(r["count"] for r in links.values())}
    if protocol == "delugi":
        starts = [trial.clocks[r["origin"]].point(r["seal_us"]).utc for r in rows]
        lo, hi = min(t.hi for t in starts), max(t.lo for t in starts)
        certain = sum(lo <= t.utc.lo and t.utc.hi <= hi for t in trial.launches)
        phase.require(certain > 1, "insufficient interior REPORT launches")
        out["cadence"] = wan.launch_residual(trial.launches, [t.est for t in starts])
        out["cadence"]["half_mean_complete_interval_upper_ms"] = (
            max(t.hi for t in starts)-min(t.lo for t in starts))/(2000*(certain-1))
        out["pool_support"] = original["pool_support_on_same_pairs"]
        out["excluded_earlier_batch_proposal_pairs"] = original["excluded_earlier_distinct_batch_proposal_pairs"]
        out["winner_signers_by_request"] = [{"leader":k[0], "first_remote":k[1], "second_remote":k[2],
                                            "count":v} for k,v in sorted(signer_counts.items())]
        out["rounds_with_both_remote_obs_and_report_join"] = len(paths)
        out["emitted_round_count"] = len(trial.props)
    return out


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--raw", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, default=HERE)
    p.add_argument("--protocol", choices=["delugi","raptr"], required=True)
    p.add_argument("--case", choices=["healthy","silent-first-leader"], required=True)
    args=p.parse_args()
    src=source_root(args.raw, args.protocol, args.case)
    summary=native_summary(src,args.protocol,args.case)
    if args.case == "healthy":
        probe=ClockProbe(args.raw/"host-clock.tsv") if args.protocol == "delugi" else None
        summary["healthy"] = healthy(src,args.protocol,probe)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    save(args.output_dir/f"{args.protocol}-{args.case}.json", summary)
    print(json.dumps({k:summary[k] for k in ("protocol","case","covered","goodput_tps","mean_admission_to_output_ms")}))


if __name__=="__main__":
    main()

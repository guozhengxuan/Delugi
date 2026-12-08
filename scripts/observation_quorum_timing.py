"""Measure the extra observation wait on the leader's own clock in a healthy n=4 trace."""

import delugi_trace as dt
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from statistics import fmean


def round_timings(directory):
    rounds = {}
    paths = {}
    docs = [json.loads((directory / f"replica-{i}.json").read_bytes()) for i in range(4)]
    current = dt.consistent_version(docs)
    for leader, doc in enumerate(docs):
        if doc["dropped"] or doc["replica"] != leader:
            raise ValueError("incomplete or misidentified replica trace")
        events = defaultdict(dict)
        replies = defaultdict(dict)
        for event in doc["events"]:
            r, name, detail = event["round"], event["event"], event["detail"]
            if dt.construction_start(event, current):
                events[r]["launch"] = event["at_us"]
            elif name == "observation_fixed":
                events[r]["own"] = event["at_us"]
            elif name == dt.quorum_event(current):
                events[r].update(freeze=event["at_us"], signers=set(detail["signers"]))
            elif name == "input_fixed" and current:
                events[r].update(fixed=event["at_us"], final=detail["signers"])
            elif name == "handler" and detail["kind"] == "OBS" and detail["accepted"]:
                peer = detail["peer"]
                replies[r].setdefault(peer, event["start_us"])
        for r, e in events.items():
            if "freeze" not in e or (current and "fixed" not in e):
                continue
            ranked = sorted((t, peer) for peer, t in replies[r].items() if peer != leader)
            if r in rounds or len(ranked) < 2:
                raise ValueError(f"round {r}: missing leader or accepted OBS timestamps")
            (first, a), (second, b) = ranked[:2]
            if current:
                dt.validate_pool(e["signers"], e["final"], leader, 4, True)
                if not (e["launch"] <= e["own"] <= e["freeze"] <= e["fixed"] and
                        {a, b} <= e["signers"] and second <= e["freeze"] and
                        all(p in replies[r] and replies[r][p] <= e["freeze"] for p in e["signers"]-{leader})):
                    raise ValueError(f"round {r}: first eligible quorum timing disagrees with signed arrivals")
                paths[r] = (leader, a, b)
                rounds[r] = {
                    "entry_to_first_remote_obs_signed": first-e["launch"],
                    "first_to_second_remote_obs": second-first,
                    "entry_to_first_quorum": e["freeze"]-e["launch"],
                    "first_quorum_to_fixed_input": e["fixed"]-e["freeze"],
                }
                continue
            if not (e["launch"] <= e["own"] <= first <= second <= e["freeze"]
                    and e["signers"] == {leader, a, b}):
                raise ValueError(f"round {r}: observed arrivals do not reconstruct the frozen signers")
            paths[r] = (leader, a, b)
            rounds[r] = {
                "report_to_first_remote_obs": first - e["launch"],
                "first_to_second_remote_obs": second - first,
                "second_remote_obs_to_freeze": e["freeze"] - second,
                "report_to_freeze": e["freeze"] - e["launch"],
            }
    return rounds, paths


def analyze(traces, rows):
    rounds, paths = round_timings(traces)
    cohort = [row for row in rows if row["protocol"] == "delugi"]
    identities = {(row["origin"], row["sequence"]) for row in cohort}
    if not cohort or len(identities) != len(cohort):
        raise ValueError("expected one row per Delugi request")
    intervals = defaultdict(list)
    by_leader = defaultdict(list)
    for row in cohort:
        choices = row["possible_rounds"]
        selected = row["winner_estimate"]
        if selected not in choices:
            raise ValueError("estimated first inclusion is absent from the admissible set")
        leader, first_peer, second_peer = paths[selected]
        by_leader[leader].append((first_peer, second_peer, rounds[selected]["first_to_second_remote_obs"]))
        for name, estimate in rounds[selected].items():
            values = [rounds[r][name] for r in choices]
            intervals[name].append((min(values), estimate, max(values)))
    current = "entry_to_first_quorum" in rounds[selected]
    return {
        "round_entry_observations": current,
        "requests": len(cohort), "unique_central_rounds": len({r["winner_estimate"] for r in cohort}),
        "requests_with_multiple_possible_first_proposals": sum(len(r["possible_rounds"]) > 1 for r in cohort),
        ("verified_rounds_with_final_inputs" if current else "verified_rounds_with_frozen_pools"): len(rounds),
        "unit": "ms, per-request average",
        "boundary": "Leader entry, signed remote arrival offsets, first eligible quorum and immutable input. Remote arrivals can precede entry." if current else "leader REPORT creation to accepted remote OBS handler start(s) to frozen three-signer pool; immediately available self observation checked in every included round",
        "intervals": "lower, central, upper over first-including proposal identities admitted by clock calibration; intervals need not attain their extremes together",
        "mean_ms": {name: [fmean(column) / 1000 for column in zip(*values)]
                    for name, values in intervals.items()},
        "by_estimated_first_leader": {
            leader: {"requests": len(rows),
                     "first_remote_signer": dict(sorted(Counter(a for a, _, _ in rows).items())),
                     "second_remote_signer": dict(sorted(Counter(b for _, b, _ in rows).items())),
                     "mean_extra_wait_ms": fmean(t for _, _, t in rows) / 1000}
            for leader, rows in sorted(by_leader.items())
        },
    }


def compare_rtt_prediction(result, matrix):
    """Predict the two fastest remote round trips using only pre-workload ping data."""
    if result.get("round_entry_observations"):
        raise ValueError("RTT-based REPORT-response predictions require a legacy polling trace")
    predicted_sum = 0.0
    by_leader = {}
    for leader, stats in result["by_estimated_first_leader"].items():
        links = [(row["median_ms"], row["to"]) for row in matrix["directed_rtt"] if row["from"] == leader]
        if {peer for _, peer in links} != set(range(4)) - {leader} or len(links) != 3:
            raise ValueError(f"leader {leader}: incomplete directed RTT matrix")
        (first, peer_a), (second, peer_b), _ = sorted(links)
        predicted = second - first
        predicted_sum += predicted * stats["requests"]
        by_leader[leader] = {
            "nearest_replica": peer_a, "next_nearest_replica": peer_b,
            "nearest_rtt_ms": first, "next_nearest_rtt_ms": second,
            "predicted_extra_wait_ms": predicted,
            "observed_minus_predicted_ms": stats["mean_extra_wait_ms"] - predicted,
        }
    return {"per_leader": by_leader,
            "request_weighted_prediction_ms": predicted_sum / result["requests"],
            "weighting": "first proposer central estimate; link ranking uses the directed pre-run median RTT from each leader"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--traces", type=Path, required=True)
    parser.add_argument("--utc-rows", type=Path, required=True)
    parser.add_argument("--rtt-matrix", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with args.utc_rows.open() as handle:
        result = analyze(args.traces, (json.loads(line) for line in handle))
    if args.rtt_matrix:
        result["rtt_prediction"] = compare_rtt_prediction(result, json.loads(args.rtt_matrix.read_bytes()))
    args.output.write_text(json.dumps(result, indent=2) + "\n")

"""Subtract healthy stage means and retain common-boundary cancellation."""
import argparse
import json
from pathlib import Path

from regional_network import network_model


HERE = Path(__file__).resolve().parent

def interval(values):
    return {"lower_ms": values[0], "mean_ms": values[1], "upper_ms": values[2]}

def difference(a, b):
    return [a[0] - b[2], a[1] - b[1], a[2] - b[0]]

def add(a, b):
    return [a[0]+b[0], a[1]+b[1], a[2]+b[2]]

def compare(source):
    healthy = {p:json.loads((source/f"{p}-healthy.json").read_text())["healthy"]
               for p in ("delugi", "raptr")}
    d, r = healthy["delugi"], healthy["raptr"]
    if d["workload"] != r["workload"]:
        raise ValueError("inconsistent workload across protocols")
    stages = {}
    for field in ("admit_to_broadcast", "broadcast_to_first_emission", "admit_to_first_emission",
                  "first_emission_to_output", "admit_to_output"):
        stages[field] = difference(d["stages"][field]["mean_ms"], r["stages"][field]["mean_ms"])
    # Cancel the Delugi broadcast time from (Delugi minus Raptr) minus the
    # productive REPORT phase. This leaves the same-leader REPORT-to-emission
    # interval, retaining ambiguity in the emitting leader if applicable.
    productive_residual = difference(d["stages"]["winning_report_to_emit"]["mean_ms"],
                                     r["stages"]["broadcast_to_first_emission"]["mean_ms"])
    center_gap = stages["broadcast_to_first_emission"][1]
    center_wait = d["stages"]["broadcast_to_winning_report"]["mean_ms"][1]
    if abs(center_gap-center_wait-productive_residual[1]) > .00001:
        raise ValueError("productive-REPORT decomposition failed to close")
    cadence = d["cadence"]
    one_way = network_model()["matrix_ms"]
    weighted_gap, matching, n = 0, 0, 0
    for row in d["winner_signers_by_request"]:
        leader, count = row["leader"], row["count"]
        peers = sorted((i for i in range(len(one_way)) if i != leader), key=one_way[leader].__getitem__)
        matching += count * (peers[:2] == [row["first_remote"], row["second_remote"]])
        weighted_gap += count * 2 * (one_way[leader][peers[1]] - one_way[leader][peers[0]])
        n += count
    if n != d["requests"]:
        raise ValueError("incomplete winner paths")
    return {"delugi_minus_raptr":{k:interval(v) for k,v in stages.items()},
            "half_mean_report_spacing_ms":cadence["half_mean_gap_ms_at_estimated_utc"],
            "half_mean_spacing_upper_ms":cadence["half_mean_complete_interval_upper_ms"],
            "broadcast_gap_min_minus_half_spacing_upper_ms":
                stages["broadcast_to_first_emission"][0]-cadence["half_mean_complete_interval_upper_ms"],
            "broadcast_gap_minus_productive_report_wait":interval(productive_residual),
            "admission_gap_minus_productive_report_wait":interval(add(productive_residual,
                                                                     stages["admit_to_broadcast"])),
            "observed_nearest_then_second_nearest_signers":{"matching_requests":matching,
                "requests":n, "weighted_second_minus_first_target_rtt_ms":weighted_gap/n,
                "observed_mean_first_to_second_obs_mailbox_ms":
                    d["stages"]["first_to_second_selected_remote_obs_mailbox"]["mean_ms"][1]},
            "unit":"milliseconds per scheduled measurement-period request, all completed",
            "intervals":"same-host clock conversion and possible earliest-proposal identities; one sample per protocol"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-dir", type=Path, default=HERE)
    p.add_argument("--output-dir", type=Path, default=HERE)
    args=p.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir/"comparison.json").write_text(json.dumps(compare(args.source_dir),indent=2)+"\n")

if __name__=="__main__":
    main()

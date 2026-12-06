"""Exercise a temporary checkout of the pinned native core at its real commit boundary."""
import argparse
import csv
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile

PIN = "96fd83154bb5e168def9a81ee8f3e90e94e46a2e"
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--checkout", type=Path, default=ROOT / "benchmarks/baselines/mysticeti")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="delugi-mysticeti-sparse-") as temp:
        work = Path(temp)
        archive = work / "source.tar"
        subprocess.run(["git", "-C", str(args.checkout), "archive", PIN, "-o", archive], check=True)
        subprocess.run(["tar", "-xf", archive, "-C", work], check=True)
        src = work / "crates/mysticeti-core/src"
        shutil.copyfile(HERE / "mysticeti_sparse.rs", src / "sparse.rs")
        with (src / "lib.rs").open("a") as stream:
            stream.write("\npub mod sparse;\n")
        (src / "bin").mkdir(exist_ok=True)
        (src / "bin/sparse.rs").write_text("fn main() { mysticeti_core::sparse::experiment(); }\n")
        environment = os.environ.copy()
        environment.update(CARGO_HOME=str(ROOT / "benchmarks/.cache/mysticeti-cargo"),
                           RUSTUP_HOME=str(ROOT / "benchmarks/toolchains/mysticeti"),
                           CARGO_INCREMENTAL="0", CARGO_PROFILE_RELEASE_DEBUG="0")
        # Defaults to a temporary target. Optional caller-provided target enables local reuse.
        trace = work / "sparse.csv"
        subprocess.run(["cargo", "+1.78", "run", "--offline", "--locked", "--release", "-p",
                        "mysticeti-core", "--bin", "sparse", "--", str(trace)],
                       cwd=work, env=environment, check=True)
        with trace.open() as stream:
            result = summarize(list(csv.reader(stream)))
    args.output.write_text(json.dumps(result, indent=2) + "\n")


def summarize(rows):
    result = {"upstream_commit": PIN, "nodes": 16, "rounds": 24, "delay_ms": 10, "wake_ms": 50,
              "repair_round_trip_ms": 20, "runs": {}}
    slot_durations = {}
    for mask in ("false", "true"):
        run = [r for r in rows if r[1] == mask]
        commits = [r for r in run if r[0] == "commit"]
        per_slot = {(int(r[2]), int(r[3]), int(r[4])): int(r[6]) - int(r[5]) for r in commits}
        if len(per_slot) != len(commits):
            raise ValueError("duplicate native commitment at a receiver")
        slot_durations[mask] = per_slot
        timings = sorted(per_slot.values())
        counts, = [r for r in run if r[0] == "total"]
        result["runs"]["sparse" if mask == "true" else "healthy"] = {
            "leader_receiver_pairs": len(timings),
            "commit_after_leader_block_ms": {
                "p50": statistics.median(timings), "p99": timings[math.ceil(.99*len(timings))-1],
                "mean": statistics.mean(timings), "max": max(timings)},
            "eligible_original_copies": int(counts[2]), "omitted_copies": int(counts[3]),
            "distinct_missing_repairs": int(counts[4]), "arrivals_suspended_at_handler_return": int(counts[5]),
            "omitted_round_recipient_pairs": [[int(r[2]), int(r[3])] for r in run if r[0] == "drop"],
        }
    healthy, sparse = slot_durations["false"], slot_durations["true"]
    if healthy.keys() != sparse.keys():
        raise ValueError("different sets of committed observer-round-author slots")
    shifts = [sparse[key] - ms for key, ms in healthy.items()]
    result["paired_proposal_to_commit_shift_ms"] = {
        "longer": sum(x > 0 for x in shifts), "unchanged": shifts.count(0),
        "shorter": sum(x < 0 for x in shifts), "min": min(shifts), "max": max(shifts),
    }
    return result


if __name__ == "__main__":
    main()

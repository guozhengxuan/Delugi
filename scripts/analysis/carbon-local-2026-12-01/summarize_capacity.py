"""Publish bounded local capacity measurements from the native runner's signed archives."""
import argparse
import hashlib
import json
from pathlib import Path
from statistics import mean


def load(path):
    return json.loads(path.read_text())


def summarize(directory):
    metrics = load(directory / "summary.json")
    native_path = directory / "trial" / "result.json"
    assert hashlib.sha256(native_path.read_bytes()).hexdigest() == metrics["native_result_sha256"]
    result = {key: metrics[key] for key in (
        "nodes", "offered_tps", "measurement_s", "warmup_s", "drain_s", "native_status",
        "native_result_sha256", "binary_sha256", "error", "cleanup_errors",
    )}
    if metrics["native_status"] != "passed":
        return result
    trial = load(native_path)
    snapshots = load(directory / "trial" / "snapshots.json")
    assert metrics["cohort_authentication"] is True and metrics["prefixes_verified"] is True
    assert trial["observer_receipt_authentication"]["verified"] is True
    result.update({key: metrics[key] for key in (
        "scheduled", "admitted", "completed", "rejected", "unfinished", "window", "subwindows",
        "admission_to_output", "mean_completed_latency_ms", "replica_written_bytes",
        "prefixes_verified", "cohort_authentication", "all_correct_completed",
    )})
    result["correct_committee_observers"] = len(snapshots)
    result["per_origin_window_ms"] = [round(1000 * r["seconds"], 2) for r in trial["per_replica"]]
    result["mean_counted_window_s"] = mean(r["seconds"] for r in trial["per_replica"])
    start = min(r["start_unix_us"] for r in trial["per_replica"]) / 1e6
    end = max(r["end_unix_us"] for r in trial["per_replica"]) / 1e6
    samples = [s for s in metrics["host_samples"] if start <= s["unix_s"] < end
               and s.get("validators") == metrics["nodes"]]
    result["host_measurement_samples"] = len(samples)
    for name in ("validator_cpu_pct", "other_cpu_pct", "compiler_cpu_pct", "other_benchmark_cpu_pct"):
        result["sampled_mean_" + name] = mean(s[name] for s in samples) if samples else None
    result["sampled_max_validator_rss_bytes"] = max((s["validator_rss_bytes"] for s in samples), default=None)
    for key in ("user_cpu_us", "system_cpu_us"):
        result[key] = sum(s["measurement_end"]["process_resources"][key] -
                          s["measurement_start"]["process_resources"][key] for s in snapshots.values())
    result["validator_cpu_seconds"] = (result["user_cpu_us"] + result["system_cpu_us"]) / 1e6
    assert abs(result["validator_cpu_seconds"] - metrics["replica_cpu_seconds"]) < 1e-5
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw_results", type=Path)
    parser.add_argument("--output", type=Path, default=Path(__file__).with_name("capacity.json"))
    args = parser.parse_args()
    runs = sorted((summarize(path) for path in args.raw_results.glob("n*-r*") if
                   (path / "summary.json").is_file()), key=lambda c: (c["nodes"], c["offered_tps"]))
    if not runs:
        parser.error("no completed native trials found")
    args.output.write_text(json.dumps(runs, indent=2) + "\n")


if __name__ == "__main__":
    main()

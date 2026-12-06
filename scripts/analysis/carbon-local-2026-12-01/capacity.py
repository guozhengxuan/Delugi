"""Run one bounded healthy loopback workload through Delugi's native process runner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time


def sample_host(binary, done, samples):
    while not done.is_set():
        report = subprocess.run(["ps", "-axo", "pcpu,rss,comm"], capture_output=True, text=True)
        totals = {"unix_s": time.time(), "validators": 0, "validator_cpu_pct": 0.0,
                  "validator_rss_bytes": 0, "other_cpu_pct": 0.0, "compiler_cpu_pct": 0.0,
                  "other_benchmark_cpu_pct": 0.0}
        if report.returncode:
            samples.append({"unix_s":time.time(),"sampling_failed":True})
            return
        for line in report.stdout.splitlines()[1:]:
            fields = line.split(None, 2)
            if len(fields) != 3:
                continue
            pct, rss, command = float(fields[0]), int(fields[1]), fields[2]
            if Path(command) == binary:
                totals["validators"] += 1
                totals["validator_cpu_pct"] += pct
                totals["validator_rss_bytes"] += rss * 1024
            else:
                totals["other_cpu_pct"] += pct
                name = Path(command).name
                if name in ("rustc", "clang", "clang++", "cc1", "ld"):
                    totals["compiler_cpu_pct"] += pct
                elif name in ("delugi-replica", "raptr-shared-node", "aptos-node"):
                    totals["other_benchmark_cpu_pct"] += pct
        samples.append(totals)
        done.wait(2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="release checkout supporting n=16 and 40")
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True, help="fresh output path")
    parser.add_argument("--nodes", type=int, choices=[16, 40], required=True)
    parser.add_argument("--rate", type=int, required=True)
    parser.add_argument("--seconds", type=float, default=10)
    parser.add_argument("--warmup", type=float, default=2)
    parser.add_argument("--drain", type=float, default=8)
    args = parser.parse_args()
    directory, binary = args.directory.resolve(), args.binary.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(args.source.resolve()/"scripts"))
    import run_sustained
    identity = hashlib.sha256(binary.read_bytes()).hexdigest()
    before = time.time()
    load_before = os.getloadavg()
    free_before = shutil.disk_usage(directory).free
    done, samples = threading.Event(), []
    monitor = threading.Thread(target=sample_host,args=(binary,done,samples))
    monitor.start()
    try:
        trial = run_sustained.run_trial(binary, directory/"trial", args.rate, args.warmup,
            args.seconds, useful_bytes=1, batch_ms=10, bound_ms=1000, drain_seconds=args.drain,
            nodes=args.nodes, resource_profile="complete-64mib-n50-v1", global_arrivals=True,
            transport={"max_outstanding_bytes": 4 * 1024**3}, collection_slack_seconds=180)
    finally:
        done.set()
        monitor.join()
    result = {"nodes":args.nodes, "offered_tps":args.rate, "measurement_s":args.seconds,
              "warmup_s":args.warmup, "drain_s":args.drain, "bound_ms":1000, "useful_bytes":1,
              "batch_ms":10,"max_outstanding_bytes":4 * 1024**3, "binary_sha256":identity,"begin_unix_s":before,"end_unix_s":time.time(),
              "load_average_before":load_before,"load_average_after":os.getloadavg(),
              "free_disk_before_bytes":free_before, "free_disk_after_bytes":shutil.disk_usage(directory).free,
              "native_status":trial["status"],"error":trial.get("error"),"cleanup_errors":trial.get("cleanup_errors"),
              "host_samples":samples}
    if "cohort" in trial:
        c=trial["cohort"]
        result.update({k:c[k] for k in ["scheduled","admitted","completed","unfinished","rejected","admission_to_output"]})
        result["window"]={k:c["window"][k] for k in ("completion_count","admission_count",
            "admission_tps","unique_completion_tps","pending_at_start","pending_at_end","carried_in_completion_count")}
        result["subwindows"]=c["window"]["stability"]["intervals"]
        result["mean_completed_latency_ms"]=trial["comparison"]["mean_latency_ms"]
        result["prefixes_verified"]=trial["agreement"]["all_correct_overlap_prefixes_verified"]
        result["cohort_authentication"]=trial["cohort_authentication"]["verified"]
        result["all_correct_completed"]=trial["observer_receipt"]["all_correct_completed"]
        result["replica_cpu_seconds"]=trial["comparison"].get("process_cpu_seconds")
        result["sum_replica_peak_rss_bytes"]=sum(v["process"]["peak_rss_bytes"] for v in trial["resources"].values())
        result["replica_written_bytes"]=trial["comparison"]["replica_tcp_written_bytes"]
    result["native_result_sha256"]=hashlib.sha256((directory/"trial/result.json").read_bytes()).hexdigest()
    (directory/"summary.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:result.get(k) for k in ["nodes","offered_tps","native_status","error","window","admitted","completed","unfinished"]}),flush=True)
    return int(trial["status"]!="passed")


if __name__ == "__main__":
    sys.exit(main())

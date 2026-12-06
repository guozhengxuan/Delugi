"""Run the signed core and compare ordering with output as payload repair slows."""

import argparse
import json
import subprocess
from pathlib import Path


def measure(binary, name, options):
    trace = json.loads(subprocess.check_output([binary, *options]))
    if not trace["pass"]:
        raise ValueError(f"{name}: exact output verification failed")
    rounds = trace["expected_rounds"]
    receiver = next(node for node in trace["replicas"] if node["replica"] == 0)
    commits = {
        str(r): max(e["at"] for e in trace["trace"]
                    if e["event"] == "direct_commit" and e["round"] == r)
        for r in rounds
    }
    peers = {s["to"] for s in trace["sends"] if s["kind"] == "FETCH" and s["from"] == 0}
    return {
        "case": name, "arguments": options, "proposals": trace["proposal_times"],
        "last_direct_commit_per_round": commits,
        "receiver_descriptor_delivery": receiver["ordered_at"],
        "receiver_output": receiver["materialized_at"], "fetch_peers": sorted(peers),
        "fetch_bytes": trace["bytes_by_kind"].get("FETCH", 0),
        "data_bytes": trace["bytes_by_kind"].get("DATA", 0),
        "verified_correct_replicas": len(trace["replicas"]),
        "distinct_transactions_per_replica": trace["expected_distinct_transactions"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    healthy = measure(args.binary.resolve(), "healthy", [])
    rows = [healthy]
    for delay in (0, 120, 600):
        row = measure(args.binary.resolve(), f"missing-data-{delay}",
                      ["--delay-payload", "--data-delay", str(delay)])
        for timing in ("proposals", "last_direct_commit_per_round", "receiver_descriptor_delivery"):
            if row[timing] != healthy[timing]:
                raise ValueError(f"ordering moved under repair delay: {row['case']} {timing}")
        if not row["fetch_peers"] or not row["data_bytes"]:
            raise ValueError("missing requests or retrieval responses")
        if rows[1:] and row["receiver_output"]["2"] != rows[1]["receiver_output"]["2"] + delay:
            raise ValueError("receiver did not track the injected DATA delay")
        rows.append(row)
    descriptor = measure(args.binary.resolve(), "missing-data-descriptor-only",
                         ["--delay-payload", "--data-delay", "120", "--descriptor-only"])
    if descriptor["fetch_peers"] != [1, 2, 3] or descriptor["receiver_output"] != rows[2]["receiver_output"]:
        raise ValueError("all-peer descriptor-only retrieval failed")
    rows.append(descriptor)
    args.output.write_text(json.dumps({
        "time_unit": "virtual ticks", "delta": 10, "Delta": 100, "nodes": 4,
        "boundary": "receiver 0 lacks producer 2 original BATCH for the whole observation horizon; injected extra delay applies to all DATA replies",
        "traffic_scope": "serialized protocol messages over non-self links across the full fixture",
        "rows": rows,
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()

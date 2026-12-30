#!/usr/bin/env python3
"""Local Figure 4 comparison with twenty independent Delugi replicas.

Run twice in fresh private directories, once with --loss. The finite workload
uses the native origin-cohort observer. The output retains missing admissions
and completions and uses each origin's monotonic load start as time zero.
"""
import argparse
import figure4_proxy
from contextlib import ExitStack
import csv
import gzip
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import time
from unittest.mock import patch

import run_network as network
import run_sustained as sustained
import run_tcp_delay as delay

ROOT = network.ROOT
FIXTURE = ROOT / "benchmark/fixtures/regional-replay"
MEMBERS = list(range(20))
PROFILE = "local-figure4-n20-v1"
EGRESS_MBPS = 100
BOUND_MS = 200
RATE = 3600


def digest(path):
    with path.open("rb") as binary:
        return hashlib.file_digest(binary, "sha256").hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def regional_matrix():
    fixture = json.loads((FIXTURE / "network-matrix.json").read_text())
    if fixture["regions"] != ["Singapore", "Frankfurt", "London", "Seoul"]:
        raise ValueError("unexpected regional order")
    rtt = {(r["from"], r["to"]): r["median_ms"] for r in fixture["directed_rtt"]}
    places = [member % 4 for member in MEMBERS]
    matrix = [[0 if i == j else 1 if x == y else (rtt[x, y] + rtt[y, x]) / 4
               for j, y in enumerate(places)] for i, x in enumerate(places)]
    return fixture["regions"], places, matrix


def workload(duration, rate=RATE, batch_ms=10):
    if not 0 < rate <= RATE or rate % len(MEMBERS) or not 1 <= batch_ms <= 1000:
        raise ValueError("require a multiple of 20 up to 3600 tx/s, and 1–1000 ms batching")
    # 250 application bytes + 20 workload metadata + 32 id + 8 length.
    return {"rate_per_replica": rate // len(MEMBERS), "total_rate": rate,
            "transaction_bytes": 310, "useful_bytes": 250, "origins": MEMBERS,
            "max_batch_transactions": 128, "arrival_queue_capacity": 65536,
            "batch_ms": batch_ms, "warmup_ms": 0, "measurement_ms": duration * 1000,
            "global_arrivals": True}


def reserve(stack):
    listener = stack.enter_context(socket.socket())
    listener.bind(("127.0.0.1", 0))
    return f"127.0.0.1:{listener.getsockname()[1]}"


def launch(binary, directory, routes, settings, args):
    keys = json.loads(subprocess.run(
        [str(binary), "--keygen", str(directory / "keys"), "--nodes", str(len(MEMBERS))],
        cwd=ROOT, stdout=subprocess.PIPE, check=True).stdout)
    with ExitStack() as stack:
        # Keep the replica and control addresses out of the 400 proxy binds.
        addresses = [reserve(stack) for _ in MEMBERS]
        controls = [reserve(stack) for _ in MEMBERS]
        routes.proxy = figure4_proxy.start(addresses, routes.delay_matrix_ms, EGRESS_MBPS, args.proxy_workers)
    config = {
        "instance": list(os.urandom(32)), "addresses": addresses, "control_addresses": controls,
        "control_token": os.urandom(32).hex(), **keys, "bound_ms": BOUND_MS,
        "chunk_capacity": 64, "workload_rounds": 4, "silent": None,
        "max_runtime_ms": settings["measurement_ms"] + (args.drain + 180) * 1000,
        "sustained": settings, "observer_mode": "full", "resource_profile": PROFILE,
        "measure_costs": args.measure_costs,
        "transport": json.loads((FIXTURE / "parameters.json").read_text())["node"]["transport"],
        **network.ordering_options(BOUND_MS, ordering_batch=args.ordering_batch, ordering_mode="recovery"),
    }
    path = directory / "config.json"
    save(path, config)
    for member in MEMBERS:
        routes.child(binary, path, member, directory)
    return network.Controller(config, directory, routes.children, streaming=True)


def collect_origin(controller, member, snapshot):
    """Verify just this origin's signed workload recipe and frozen cohort.

    Downloading output ledgers from every replica would multiply the number
    of rows by 20. Ordered output agreement is independently checked by prefix.
    """
    load = snapshot["load"]
    rows = []
    expected = controller.config["sustained"]
    count = expected["measurement_ms"] * expected["rate_per_replica"] // 1000
    manifest = None
    while len(rows) < count:
        page = controller.request(member, "cohort", offset=len(rows), limit=1024)["reply"]["data"]
        if manifest is None:
            manifest = page["manifest"]
        if (page["replica"] != member or page["total"] != count
                or page["manifest"] != manifest or not page["entries"]):
            raise AssertionError("origin cohort changed or was truncated")
        rows.extend(page["entries"])
        if len(rows) > count or page.get("next_offset") != (len(rows) if len(rows) < count else None):
            raise AssertionError("noncontiguous origin cohort page")
    sustained.validate_workload_manifests(
        {member: {"requests": rows, "manifest": manifest}}, controller.config)
    start = load["start_elapsed_us"]
    if manifest["body"]["start_elapsed_us"] != start:
        raise AssertionError("origin manifest and local workload clock disagree")
    entries, admitted, completed, latency = [], 0, 0, 0
    for row in rows:
        a, b = row["admitted_us"], row["materialized_us"]
        if row["origin"] != member or (a is not None and a < start):
            raise AssertionError("incorrect origin or admission timestamp")
        if b is not None:
            if a is None or b < a or b > snapshot["elapsed_us"]:
                raise AssertionError("invalid origin output timestamp")
            latency += b - a
            completed += 1
        admitted += int(a is not None)
        entries.append((member, None if a is None else a - start, None if b is None else b - start))
    if (admitted, completed, latency) != (load["admitted"], load["completed"], load["latency_sum_us"]):
        raise AssertionError("per-request origin times differ from native observer totals")
    return entries, manifest


def resource_sample(children, directory, proxy):
    # A single ps call for every child, avoiding 20 process-tree walks per poll.
    pids = {child.process.pid for child in children}
    lines = subprocess.check_output(
        ["ps", "-p", ",".join(map(str, sorted(pids))), "-o", "pid=", "-o", "rss="], text=True)
    rss = {int(pid): int(kib) * 1024 for pid, kib in map(str.split, lines.splitlines())}
    if set(rss) != pids:
        raise RuntimeError("one or more owned replicas were unavailable for sampling")
    size = sum(path.stat().st_size for path in directory.rglob("*") if path.is_file())
    if sum(rss.values()) > 12 * 1024**3 or size > 32 * 1024**3:
        raise RuntimeError("aggregate RSS or output exceeds the local replay limit")
    links = list(proxy.records)
    if any(c["closed"] or c.get("error") for c in links):
        raise RuntimeError("proxy connection interrupted during measurement or drain")
    return {"observed_us": time.time_ns() // 1000, "owned_rss_bytes": sum(rss.values()),
            "run_bytes": size, "open_connections": len(links),
            "sender_bytes": [link.bytes for link in proxy.egress]}


def drive(controller, directory, duration, drain, result, proxy):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        controller.check()
        if all(any(e.get("event") == "ready" for e in c.events) for c in controller.children):
            break
        time.sleep(.025)
    else:
        raise TimeoutError("replicas did not start")
    controller.many(MEMBERS, "start")
    epoch = time.time_ns() // 1000 + 1_000_000
    controller.many(MEMBERS, "load", start_unix_us=epoch)
    remaining = (epoch - time.time_ns() // 1000) / 1e6
    if remaining <= 0:
        raise TimeoutError("replicas were not armed before common start")
    result["load_start_unix_us"] = epoch
    until = time.monotonic() + remaining + duration + drain
    print(f"Delugi armed for {duration}s plus {drain}s drain", flush=True)
    with (directory / "resources.jsonl").open("x") as log:
        while time.monotonic() < until:
            controller.check()
            sample = resource_sample(controller.children, directory, proxy)
            print(json.dumps(sample), file=log, flush=True)
            time.sleep(max(0, min(1, until - time.monotonic())))
    controller.many(MEMBERS, "quiesce")
    deadline, previous, stable_at = time.monotonic() + 20, None, None
    while time.monotonic() < deadline:
        snapshots = controller.snapshots()
        counters = [sustained.tcp_counters(s) for s in snapshots.values()]
        if all(network.queued_frames(s) == 0 for s in snapshots.values()) and previous == counters:
            stable_at = stable_at or time.monotonic()
            if time.monotonic() - stable_at >= .1:
                break
        else:
            stable_at = None
        previous = counters
        time.sleep(.08)
    else:
        raise TimeoutError("frames still in transit after quiescence")
    sustained.assert_healthy(snapshots)
    result["recovery"] = network.validate_recovery_snapshots(controller.config, snapshots)
    if not all(s["resource_profile"] == PROFILE and s["ordering_batch"] == controller.config["ordering_batch"]
               for s in snapshots.values()):
        raise AssertionError("unexpected committee profile or ordering bundling")
    result["agreement"] = sustained.assert_correct_prefixes(controller, snapshots, MEMBERS)
    result["executed_counts"] = [snapshots[i]["executed_count"] for i in MEMBERS]
    result["admitted"] = sum(s["load"]["admitted"] for s in snapshots.values())
    result["completed"] = sum(s["load"]["completed"] for s in snapshots.values())
    print(f"Delugi completed {result['completed']}/{result['admitted']} admissions", flush=True)
    result["origins"] = []
    manifests = {}
    with gzip.open(directory / "origins.csv.gz", "wt", newline="", compresslevel=4) as output:
        writer = csv.writer(output)
        writer.writerow(("origin", "admitted_us", "materialized_us"))
        for member in MEMBERS:
            entries, manifests[member] = collect_origin(controller, member, snapshots[member])
            writer.writerows(entries)
            load = snapshots[member]["load"]
            result["origins"].append({
                "planned": len(entries), "admitted": load["admitted"], "completed": load["completed"],
                "mean_latency_ms": (load["latency_sum_us"] / (1000 * load["completed"])
                                    if load["completed"] else None)})
    save(directory / "manifests.json", manifests)
    result["origins_sha256"] = digest(directory / "origins.csv.gz")
    controller.many(MEMBERS, "stop")
    for child in controller.children:
        child.process.wait(timeout=10)


def run(args):
    from figure4_loss import prepare_trial, verify
    binary, directory = args.binary.resolve(strict=True), args.directory.resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    regions, places, matrix = regional_matrix()
    settings = workload(args.duration, args.rate, args.batch_ms)
    result = {"status": "failed", "binary": str(binary), "binary_sha256": digest(binary),
              "machine": network.machine_metadata(), "script_sha256": digest(Path(__file__)),
              "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "git_status": subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True).splitlines(),
              "fixture_sha256": digest(FIXTURE / "network-matrix.json"),
              "loss_script_sha256": digest(ROOT / "scripts/figure4_loss.py"),
              "proxy_script_sha256": digest(ROOT / "scripts/run_tcp_delay.py"),
              "ordering_batch": args.ordering_batch, "measure_costs": args.measure_costs, "rate": args.rate,
              "regions": regions, "source_order": places, "one_way_ms": matrix,
              "egress_mbps": EGRESS_MBPS, "bound_ms": BOUND_MS, "sustained": settings,
              "loss": args.loss, "fault_at_s": args.fault_at, "sender": 0, "seed": args.seed,
              "duration_s": args.duration, "drain_s": args.drain,
              "endpoint": "origin admission to first eligible local materialized output"}
    routes = delay.ProxiedChildren(0, matrix, EGRESS_MBPS)
    try:
        omission = prepare_trial(directory / "omission", args)
        if args.publications:
            result.update(publications=True, trace=args.trace, proxy_workers=args.proxy_workers, fault_end_s=args.fault_end, delay_ms=args.delay_ms,
                          publication_kind="BATCH", target_leader=args.target_leader,
                          encoded_transaction_bytes=310, useful_bytes=250)
        environment = {"DELUGI_LOCAL_OMISSION_DIR": str(omission)}
        if args.trace:
            environment.update(DELUGI_CAUSAL_TRACE_DIR=str(directory / "causal"),
                               DELUGI_CAUSAL_TRACE_STRIDE="1", DELUGI_CAUSAL_TRACE_MAX_EVENTS="400000")
        with patch.dict(os.environ, environment):
            controller = launch(binary, directory, routes, settings, args)
        try:
            result["config_sha256"] = digest(directory / "config.json")
            drive(controller, directory, args.duration, args.drain, result, routes.proxy)
        finally:
            controller.save()
            result["children"] = [child.finish() for child in routes.children]
        if any(c["exit_code"] or c["telemetry_errors"] for c in result["children"]):
            raise RuntimeError("one or more Delugi replicas failed")
        routes.close()
        report = routes.proxy.report()
        save(directory / "proxy.json", report)
        delay.verify_proxy(report)
        links = {(r["source_replica"], r["destination_replica"]) for r in report["connections"]
                 if r["client_to_replica"]["forwarded_bytes"]}
        if links != {(i, j) for i in MEMBERS for j in MEMBERS if i != j}:
            raise ValueError("missing directed proxy routes")
        result["routes"] = len(links)
        result["omissions"] = verify(directory / "omission")
        if digest(binary) != result["binary_sha256"]:
            raise ValueError("binary changed during measurement")
        result["status"] = "passed"
    except BaseException as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        try:
            if routes.proxy is None or not routes.proxy.closed:
                routes.close()
        finally:
            save(directory / "summary.json", result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument("directory", nargs="?", type=Path)
    output.add_argument("--output", type=Path)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/debug/delugi-replica")
    parser.add_argument("--duration", type=int, default=100)
    parser.add_argument("--drain", type=int, default=21)
    parser.add_argument("--batch-ms", type=int, default=10)
    parser.add_argument("--rate", type=int, default=RATE)
    parser.add_argument("--ordering-batch", action="store_true",
                        help="bundle enabled ordering messages after per-recipient omission")
    parser.add_argument("--trace", action="store_true")
    parser.add_argument("--measure-costs", action="store_true")
    parser.add_argument("--loss", action="store_true")
    parser.add_argument("--seed", type=int, default=91)
    parser.add_argument("--fault-at", type=int, default=60)
    from figure4_loss import add_publication_options
    add_publication_options(parser)
    parser.add_argument("--proxy-workers", type=int, default=1, choices=range(1, 9))
    args = parser.parse_args()
    args.directory = args.output or args.directory
    if not (0 < args.fault_at < args.duration <= (180 if args.publications else 120) and 0 < args.drain <= 25):
        parser.error("require 0 < fault-at < duration ≤ 120 (180 for publications) and 0 < drain ≤ 25")
    os.umask(0o077)
    run(args)


if __name__ == "__main__":
    main()

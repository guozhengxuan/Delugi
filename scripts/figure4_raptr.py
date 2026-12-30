#!/usr/bin/env python3
"""Local macOS Figure 4 diagnostic for twenty independent Raptr processes.

Use a fresh output directory per run. Pass --loss for a scheduled omission.
The dedicated local build and verifier authenticate signed replica receipts
and bound files. This diagnostic does not repeat per-transaction verification
offline and is separate from sustained qualification and cloud deployment.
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
import secrets
import subprocess
import time

from evaluation_parameters import raptr_options, transport
from figure4_delugi import (BOUND_MS, EGRESS_MBPS, FIXTURE, MEMBERS, RATE,
                            regional_matrix, reserve)
import run_raptr_shared_local as native
from run_raptr_sustained import journal
import run_tcp_delay as delay

PROFILE = "loopback-figure4-n20-v1"
SHIM = Path(__file__).with_name("raptr_loopback_routes.c")
QS = {"sender_max_batch_txns": 450, "sender_max_total_txns": 450,
      "receiver_max_batch_txns": 450, "batch_generation_poll_interval_ms": 150}


def config_for(directory, addresses, rate, duration, drain, qs_memory_quota=None, *, publications=False):
    """Constrain this separate native profile to the measured local setting."""
    if not (len(addresses) == len(set(addresses)) == len(MEMBERS) == 20
            and all(delay.address_tuple(a)[0] == "127.0.0.1" for a in addresses)
            and 0 < rate <= RATE and rate % 20 == 0
            and 0 < duration <= (180 if publications else 100) and 0 < drain <= 21):
        raise ValueError("invalid Figure 4 load or local process configuration")
    per_origin = rate * duration // 20
    qs = QS.copy()
    if qs_memory_quota is not None:
        # The pinned QuotaManager requires memory <= the native DB quota.
        if type(qs_memory_quota) is not int or not 0 < qs_memory_quota <= 300_000_000:
            raise ValueError("invalid per-author QS memory quota")
        qs["memory_quota"] = qs_memory_quota
    settings = native.bounded_json(FIXTURE / "parameters.json")
    return {
        "schema": 2, "epoch": 1, "run_id": secrets.token_hex(32),
        "deployment_profile": PROFILE, "addresses": addresses,
        "key_directory": str(directory / "private-keys"),
        "output_directory": str(directory / "replicas"), "arm_path": str(directory / "arm.json"),
        "delta_ms": BOUND_MS, "measurement_duration_ms": duration * 1000, "drain_ms": drain * 1000,
        "finite_workload": {"counts": [per_origin] * 20, "useful_bytes": 30,
                            "interval_us": 0, "start_delay_ms": 0},
        "sustained_workload": {"total_honest_input_tps": rate, "honest_origins": MEMBERS,
                               "spool_limit_bytes": max(64 * 1024**2, per_origin * (3 * 30 + 8192))},
        "limits": dict(native.DEFAULT_LIMITS, **native.EXECUTOR_LIMITS, max_journal_bytes=4 * 1024**3),
        "materialization_delay_ms": 0, "payload_fault": None,
        "transport": transport(settings["node"]["transport"]), **raptr_options({"quorum_store": qs}),
    }


def check_build(binary):
    verifier = binary.with_name("raptr-local-figure4-verify")
    receipt = native.bounded_json(binary.with_name("raptr-local-figure4.json"))
    if (receipt.get("format") != "raptr-local-figure4-v1"
            or native.sha256(binary) != receipt.get("sha256")
            or native.sha256(verifier) != receipt.get("verifier_sha256")):
        raise ValueError("unexpected diagnostic build or verifier")
    return verifier, receipt


def route_ports(addresses, proxy_row, source):
    if len(proxy_row) != 20 or source not in MEMBERS:
        raise ValueError("expected one complete source route table")
    return ",".join(f"{delay.address_tuple(addresses[t])[1]}={delay.address_tuple(proxy_row[t])[1]}"
                    for t in MEMBERS if t != source)


def sample(children, directory):
    """Sample the twenty process groups with one process-table read."""
    groups = {child.owned.group for child in children}
    rss = sum(item["rss_bytes"] for item in native.ownership.process_table() if item["group"] in groups)
    if rss > 16 * 1024**3:
        raise RuntimeError("aggregate process RSS exceeded 16 GiB")
    for child in children:
        if child.process.poll() not in (0, None):
            raise RuntimeError(f"replica {child.id} failed, see process-{child.id}.stderr")
        for log in (child.stdout, child.stderr):
            if Path(log.name).stat().st_size > native.MAX_LOG:
                raise RuntimeError("oversized replica log")
    size = 0
    for path in directory.rglob("*"):
        if path.is_symlink():
            raise ValueError("unexpected symlink in local run directory")
        if path.is_file():
            size += path.stat().st_size
    if size > 32 * 1024**3:
        raise RuntimeError("run directory exceeded 32 GiB")
    return {"observed_us": native.clock_us(), "owned_rss_bytes": rss, "run_bytes": size}


def link_delays(connections):
    """Chunk-weighted excess over baseline, including emulated egress queues."""
    result = {}
    for name in ("client_to_replica", "replica_to_client"):
        chunks = sum(c[name]["forwarded_chunks"] for c in connections)
        excess = sum(c[name]["forward_delay_sum_us"] / 1000
                     - c["requested_delay_ms"][name] * c[name]["forwarded_chunks"] for c in connections)
        result[name] = {"chunks": chunks, "mean_excess_ms": excess / chunks if chunks else None,
                        "read_bytes": sum(c[name]["read_bytes"] for c in connections),
                        "forwarded_bytes": sum(c[name]["forwarded_bytes"] for c in connections)}
    return result


def run_nodes(binary, directory, args, result, omission, proxy, config):
    library = directory / "raptr-loopback.dylib"
    subprocess.run(["clang", "-Wall", "-Wextra", "-Werror", "-O2", "-dynamiclib",
                    str(SHIM), "-o", str(library)], check=True)
    result.update(shim_source_sha256=native.sha256(SHIM), shim_sha256=native.sha256(library))
    path = directory / "config.json"
    native.atomic_json(path, config)
    config_hash = native.sha256(path)
    result["configuration_sha256"] = config_hash
    deadline = time.monotonic() + 300
    native.run_command(binary, ["--protocol", "raptr", "--keygen", config["key_directory"],
                                "--nodes", "20"], directory, "keygen", deadline)
    Path(config["output_directory"]).mkdir()
    children = []
    try:
        for i in MEMBERS:
            routes = route_ports(config["addresses"], proxy.addresses_by_source[i], i)

            def launch(argv, routes=routes, **kwargs):
                kwargs["env"].update(DYLD_INSERT_LIBRARIES=str(library),
                                     DELUGI_BENCH_LOOPBACK_PEERS=routes,
                                     DELUGI_LOCAL_OMISSION_DIR=str(omission))
                return subprocess.Popen(argv, **kwargs)

            children.append(native.Child(binary, path, i, directory, popen=launch))
        ready = native.wait_ready(children, config, config_hash, deadline, directory)
        epoch = native.clock_us() + 500_000
        if any(r["ready_us"] >= epoch for r in ready.values()):
            raise ValueError("arm before readiness")
        result["epoch_us"] = epoch
        native.atomic_json(config["arm_path"], {"schema": 1, "run_id": config["run_id"],
                           "configuration_sha256": config_hash, "epoch_us": epoch})
        # Preserve a view of all active routes before native simultaneous close.
        # Final proxy stats can contain reset streams/in-flight bytes at cutoff.
        deadline = time.monotonic() + args.duration + args.drain + 180
        with (directory / "resources.jsonl").open("x") as log:
            while time.monotonic() < deadline:
                usage = sample(children, directory)
                usage["links"] = link_delays(proxy.records)
                print(json.dumps(usage), file=log, flush=True)
                if usage["observed_us"] < epoch + args.duration * 10**6:
                    if any(c["closed"] or c.get("error") for c in proxy.records):
                        raise RuntimeError("peer connection failed during load")
                    result["last_live_sample"] = usage
                if all(child.process.poll() == 0 for child in children):
                    break
                time.sleep(1)
            else:
                raise TimeoutError("native replicas exceeded deadline")
    finally:
        cleanup = result["children"] = []
        for child in reversed(children):
            try:
                cleanup.append(child.finish())
            except Exception as e:
                cleanup.append({"id": child.id, "error": str(e)})
    if any(item.get("cleanup", {}).get("status") != "completed"
           or item["cleanup"]["remaining"] or item.get("exit_code") != 0 for item in cleanup):
        raise RuntimeError("replica failure or incomplete cleanup")


def verify_receipts(verifier, directory, config, config_hash):
    path = directory / "config.json"
    if native.sha256(path) != config_hash:
        raise ValueError("configuration changed")
    index = directory / "archive-index.json"
    native.atomic_json(index, {"schema": 1, "run_id": config["run_id"],
                       "configuration_sha256": config_hash,
                       "receipts": [f"replicas/node-{i}/final.json" for i in MEMBERS]})
    verified = native.run_command(verifier, ["--config", str(path), "--verify-local-figure4-archive",
                                  str(index)], directory, "verify", time.monotonic() + 180)
    if (verified.get("schema") != 1 or verified.get("verified") is not True
            or verified.get("verified_signers") != MEMBERS
            or verified.get("index_sha256") != native.sha256(index)
            or verified.get("verification_scope") != "signed-receipts-and-file-digests-only"):
        raise ValueError("incomplete Raptr receipt authentication")
    return verified


def output_prefix(directory, member, epoch, deadline):
    """Compare ordered native identities and reconcile every credited output."""
    prefix, credited = [], {}
    last = epoch
    for section in journal(directory / "output.jsonl"):
        append = section["append_us"]
        if section["ordinal"] != len(prefix) or not last <= append < deadline:
            raise ValueError("invalid application output order")
        last = append
        batches = []
        for batch in section["batches"]:
            transactions = []
            for tx in batch["transactions"]:
                request_id = tx["request_id"]
                if tx["own_credit"]:
                    if (not tx["eligible"] or not tx["first_seen"] or tx["origin"] != member
                            or request_id in credited):
                        raise ValueError("inconsistent or duplicate origin credit")
                    credited[request_id] = append
                transactions.append(request_id)
            batches.append([batch["key"], batch["native_info_bcs_hex"], transactions])
        prefix.append(native.digest([section["block"], section["section"], batches]))
    return prefix, credited


def payload_amplification(directory):
    """Signed cumulative transport counters, including drain and any retries."""
    payload = retries = admitted = 0
    for member in MEMBERS:
        body = native.bounded_json(directory / f"replicas/node-{member}/final.json")["body"]
        admitted += body["counts"]["admitted"]
        peers = body["transport"]["peers"]
        if set(peers) != {str(i) for i in MEMBERS if i != member}:
            raise ValueError("incomplete peer counters")
        for peer in peers.values():
            payload += peer["written_categories"]["payload_bytes"]
            retries += peer["retries"]
    baseline = admitted * 310 * (len(MEMBERS) - 1)
    return {"written_payload_bytes": payload, "transport_retries": retries,
            "single_broadcast_bytes": baseline, "ratio": payload / baseline if baseline else None,
            "scope": "through shutdown, including retries, relative to one send per admitted tx per peer"}


def collect_origin(writer, directory, member, epoch, deadline, planned, qs_memory_quota=None):
    """Preserve one row per scheduled transaction, including missing outputs."""
    body = native.bounded_json(directory / "final.json")["body"]
    if (body["id"] != member or body["status"] != "completed" or body["epoch_us"] != epoch
            or body["deadline_us"] != deadline or body["freeze_us"] < deadline):
        raise ValueError("incorrect replica status or load boundaries")
    qs = native.bounded_json(directory / "effective-profile.json")["quorum_store"]
    if any(qs.get(k) != v for k, v in dict(QS, opt_qs_minimum_batch_age_usecs=30_000).items()):
        raise ValueError("unexpected native Quorum Store settings")
    if qs_memory_quota is not None and qs.get("memory_quota") != qs_memory_quota:
        raise ValueError("unexpected native Quorum Store memory quota")
    prefix, credited = output_prefix(directory, member, epoch, deadline)
    count = admitted = completed = latency = 0
    for tx, row in zip(journal(directory / "planned.jsonl"), journal(directory / "requests.jsonl"),
                       strict=True):
        raw = bytes.fromhex(tx["native_transaction_bcs_hex"])
        if (len(raw) != 310 or tx["useful_bytes"] != 30 or row["useful_bytes"] != 30
                or tx["sequence"] != count or row["sequence"] != count
                or tx["request_id"] != row["request_id"]
                or hashlib.sha256(raw).hexdigest() != row["request_id"]):
            raise ValueError("transaction identity, sequence or size mismatch")
        count += 1
        a, b = row["admitted_us"], row["first_materialized_us"]
        if b != credited.pop(row["request_id"], None):
            raise ValueError("origin credit differs from application append")
        if a is not None:
            if not epoch <= a <= body["freeze_us"]:
                raise ValueError("invalid admission timestamp")
            admitted += 1
        if b is not None:
            if a is None or not a <= b <= body["freeze_us"]:
                raise ValueError("invalid origin output timestamp")
            completed += 1
            latency += b - a
        writer.writerow([member, None if a is None else a - epoch, None if b is None else b - epoch])
    if (credited or count != planned or body["counts"]["admitted"] != admitted
            or body["counts"]["origin_completed"] != completed):
        raise ValueError("origin cohort mismatch")
    return prefix, {"planned": planned, "admitted": admitted, "completed": completed,
                    "mean_latency_ms": latency / (1000 * completed) if completed else None}


def run(args):
    from figure4_loss import prepare_trial, verify
    directory = args.output.resolve()
    binary = args.binary.resolve()
    verifier, receipt = check_build(binary)
    regions, places, matrix = regional_matrix()
    result = {"status": "failed", "build": receipt, "script_sha256": native.sha256(__file__),
              "regions": regions, "source_order": places, "one_way_ms": matrix,
              "egress_mbps": EGRESS_MBPS, "bound_ms": BOUND_MS, "rate": args.rate,
              "loss": args.loss, "fault_at_s": args.fault_at, "sender": 0, "seed": args.seed,
              "duration_s": args.duration, "drain_s": args.drain, "trace": args.trace,
              "endpoint": "origin admission to first eligible local materialized output"}
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    try:
        omission = prepare_trial(directory / "omission", args)
        if args.publications:
            result.update(publications=True, proxy_workers=args.proxy_workers, fault_end_s=args.fault_end, delay_ms=args.delay_ms,
                          publication_kind="QS_BATCH", target_leader=args.target_leader,
                          encoded_transaction_bytes=310, useful_bytes=30)
        with ExitStack() as stack:
            addresses = [reserve(stack) for _ in MEMBERS]
            config = config_for(directory, addresses, args.rate, args.duration, args.drain,
                                args.qs_memory_quota, publications=args.publications)
            result["qs_memory_quota_override_bytes_per_author"] = args.qs_memory_quota
            if args.trace:
                config["latency_trace"] = {"max_events": 250_000}
            proxy = figure4_proxy.start(addresses, matrix, EGRESS_MBPS, args.proxy_workers)
        try:
            run_nodes(binary, directory, args, result, omission, proxy, config)
        finally:
            proxy.close()
            report = proxy.report()
            native.atomic_json(directory / "proxy.json", report)
        links = {(r["source_replica"], r["destination_replica"]) for r in report["connections"]
                 if r["client_to_replica"]["forwarded_bytes"]}
        if links != {(i, j) for i in MEMBERS for j in MEMBERS if i != j}:
            raise ValueError("missing directed proxy routes")
        if any(r[d]["queue_capacity_waits"] for r in report["connections"]
               for d in ("client_to_replica", "replica_to_client")):
            raise ValueError("delay proxy capacity exceeded")
        result["routes"] = len(links)
        result["proxy_at_cleanup"] = {"links": link_delays(report["connections"]),
                                      "streams_with_errors": sum(bool(c.get("error"))
                                               for c in report["connections"])}
        result["omissions"] = verify(directory / "omission")
        if check_build(binary) != (verifier, receipt):
            raise ValueError("build changed")
        result["authentication"] = verify_receipts(verifier, directory, config, result["configuration_sha256"])
        epoch = result["epoch_us"]
        end = epoch + (args.duration + args.drain) * 10**6
        origins = directory / "origins.csv.gz"
        prefixes, populations = {}, []
        with gzip.open(origins, "wt", newline="", compresslevel=4) as stream:
            writer = csv.writer(stream)
            writer.writerow(("origin", "admitted_us", "materialized_us"))
            for i in MEMBERS:
                prefixes[i], stats = collect_origin(writer, directory / f"replicas/node-{i}", i, epoch,
                                                     end, config["finite_workload"]["counts"][i],
                                                     args.qs_memory_quota)
                populations.append(stats)
        result["origins"] = populations
        pools = [item["counts"]["benchmark_mempool"] for item in result["authentication"]["replicas"]]
        if len(pools) != len(MEMBERS) or any(
                pool["adapter"] != "aptos-node-simple-mempool-fifo-v1"
                or pool["pulled"] > member["admitted"]
                or pool["pending"] > pool["pulled"]
                or pool["returned_transactions"] != pool["requeued_transactions"]
                for pool, member in zip(pools, populations)):
            raise ValueError("unexpected Raptr benchmark mempool or repeated pulls")
        result["benchmark_mempool"] = {
            key: sum(pool[key] for pool in pools) for key in (
                "queued", "pulled", "pending", "pre_epoch_pulls", "cancelled_pulls",
                "returned_transactions", "requeued_transactions")
        }
        result["payload_amplification"] = payload_amplification(directory)
        result["prefixes"] = native.compare_prefixes(prefixes)
        result["prefixes"]["scope"] = "block, section, batch and ordered request identifiers"
        result["origins_sha256"] = native.sha256(origins)
        result["status"] = "passed"
    except BaseException as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        native.atomic_json(directory / "summary.json", result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--duration", type=int, default=100)
    parser.add_argument("--drain", type=int, default=21)
    parser.add_argument("--rate", type=int, default=RATE)
    parser.add_argument("--loss", action="store_true")
    parser.add_argument("--qs-memory-quota", type=int,
                        help="Override native in-memory QS payload bytes per author per replica. "
                             "Overflow uses the existing persistent store.")
    parser.add_argument("--trace", action="store_true",
                        help="save native per-replica batch, proposal, commit and output timestamps")
    parser.add_argument("--seed", type=int, default=91)
    parser.add_argument("--fault-at", type=int, default=60)
    from figure4_loss import add_publication_options
    add_publication_options(parser)
    parser.add_argument("--proxy-workers", type=int, default=1, choices=range(1, 9))
    args = parser.parse_args()
    if not 0 < args.fault_at < args.duration <= (180 if args.publications else 100):
        parser.error("require 0 < fault-at < duration ≤ 100 (180 for publications)")
    os.umask(0o077)
    run(args)


if __name__ == "__main__":
    main()

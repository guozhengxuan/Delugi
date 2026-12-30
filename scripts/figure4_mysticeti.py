#!/usr/bin/env python3
"""Local, 20-authority Mysticeti-C Figure 4 diagnostic.

After building the native binaries, run from the repository root:
  python3 scripts/figure4_mysticeti.py --output /tmp/mysticeti-loss --loss
Repeat without --loss in a fresh directory for the control. Uses loopback
only, 100 seconds at 3,600 tx/s plus 21 seconds of drain. The observer drops
whole logical messages before egress serialization and delay, never TCP
segments, startup frames, or pings. As in the saved trial, the pinned
enable_synchronizer=false setting runs periodic missing-block fetches.
With --publications, the native process chooses only first payload-bearing
own-block copies. The proxy then observes frames without impairing traffic.
Output evidence comes from native JSONL logs.
"""
import argparse
import asyncio
from collections import Counter
from contextlib import ExitStack
import csv
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import time
from unittest.mock import patch

from figure4_delugi import (EGRESS_MBPS, MEMBERS, RATE, ROOT, digest,
                            regional_matrix, reserve, save)
from figure4_loss import add_publication_options, prepare, prepare_trial, verify
import run_tcp_delay as delay

KINDS = ("Subscribe", "Block", "RequestBlocks", "BlockNotFound")
NATIVE_ENABLE_SYNCHRONIZER = False


def synchronizer_settings():
    """At 96fd831, BlockFetcherWorker::sync_strategy returns early when true."""
    # Preserve the legacy raw field. These are SynchronizerParameters defaults,
    # with grace measured from the first missing-block sample, not the omission.
    return {"synchronizer": NATIVE_ENABLE_SYNCHRONIZER,
            "native_enable_synchronizer": NATIVE_ENABLE_SYNCHRONIZER,
            "periodic_missing_block_fetch_enabled": not NATIVE_ENABLE_SYNCHRONIZER,
            "missing_block_sample_precision_s": 5, "missing_block_grace_period_s": 15}


class Experiment:
    """The proxy accepts a single bidirectional session per pair of authorities."""
    def __init__(self, proxy, directory, stack, *, publications=False):
        self.proxy = proxy
        self.address = {delay.address_tuple(addr)[1]: (i, j)
                        for i, row in enumerate(proxy.addresses_by_source) for j, addr in enumerate(row)}
        self.backends = {int(addr[1]): i for i, addr in enumerate(proxy.targets)}
        self.publications = publications
        self.sender = 0
        self.logs = []
        if not publications:
            header, offsets = (directory / "schedule.txt").read_text().splitlines()
            self.begin, self.end, self.sender, self.loss = map(int, header.split()[1:])
            self.positions = list(map(int, offsets.split()))
            for i in MEMBERS:
                stream = stack.enter_context((directory / f"replica-{i}.csv").open("x", newline=""))
                writer = csv.writer(stream)
                writer.writerow(("elapsed_us", "sequence", "peer", "kind", "bytes", "omitted"))
                self.logs.append(writer)
        self.start = None
        self.stopping = False
        self.sequences = Counter()
        self.stats = Counter()
        self.events, self.errors = [], []

    def record(self, src, dst, body):
        us = round((time.monotonic() - self.start) * 1e6) if self.start is not None else -1
        kind = struct.unpack_from("<I", body)[0]
        if kind >= len(KINDS):
            raise ValueError("unknown Mysticeti frame")
        refs = []
        if kind == 1:
            if len(body) < 68 or len(body) != 12 + struct.unpack_from("<Q", body, 4)[0]:
                raise ValueError("invalid block length")
            refs = [body[12:68].hex()]
        if kind in (2, 3):
            if len(body) != 12 + 56 * struct.unpack_from("<Q", body, 4)[0]:
                raise ValueError("invalid block reference count")
            refs = [body[i:i + 56].hex() for i in range(12, len(body), 56)]
        drop = False
        if not self.publications and self.begin <= us < self.end:
            seq = self.sequences[src]
            drop = bool(self.loss and src == self.sender and seq % 100 == self.positions[seq // 100])
            self.sequences[src] += 1
            self.logs[src].writerow([us, seq, dst, KINDS[kind], len(body), int(drop)])
            self.stats["during"] += 1
            self.stats["source"] += int(src == self.sender)
            self.stats["dropped"] += int(drop)
        self.stats["all"] += 1
        # Keep all requests, repairs and affected-sender blocks for diagnosis.
        if drop or kind != 1 or src != struct.unpack_from("<Q", body, 12)[0] or src == self.sender:
            self.events.append([us / 1e6, src, dst, kind, drop, refs])
        return drop

    def wrap(self, original):
        async def stream(reader, writer, seconds, counters, egress):
            src = self.proxy.egress.index(egress)
            peer = writer.get_extra_info("peername")
            local = writer.get_extra_info("sockname")[1]
            reverse = local in self.address
            if peer[0] != "127.0.0.1" or (reverse and self.address[local][1] != src):
                raise ValueError("unexpected proxy route")
            dst = self.address[local][0] if reverse else self.backends[peer[1]]

            class Source:
                startup = True
                pending = b""

                async def read(inner, size):
                    try:
                        if inner.startup:
                            head = await reader.readexactly(8 if reverse else 88)
                            if reverse:
                                if int.from_bytes(head, "big") != 0xaeae:
                                    raise ValueError("unexpected handshake reply")
                            elif struct.unpack_from(">QQQ", head) != (0xfefe0001, src, dst):
                                raise ValueError("handshake authority mismatch")
                            inner.startup = False
                            return head
                        while not inner.pending:
                            head = await reader.readexactly(4)
                            length = int.from_bytes(head, "big")
                            if length > 16 * 1024**2:
                                raise ValueError("oversized protocol message")
                            body = await reader.readexactly(length or 8)
                            if not length or not self.record(src, dst, body):
                                inner.pending = head + body
                        chunk, inner.pending = inner.pending[:size], inner.pending[size:]
                        return chunk
                    except asyncio.IncompleteReadError:
                        return b""
                    except Exception as error:
                        if self.stopping and isinstance(error, (ConnectionResetError, BrokenPipeError)):
                            self.stats["post_stop_resets"] += 1
                            return b""
                        self.errors.append([src, dst, str(error)])
                        raise

            return await original(Source(), writer, seconds, counters, egress)
        return stream


def configure(public):
    for key, value in {"port_mode": "explicit_signed", "enable_pipelining": "true",
                       "number_of_leaders": "2", "consensus_only": "true",
                       "enable_metrics_server": "false",
                       "enable_synchronizer": str(NATIVE_ENABLE_SYNCHRONIZER).lower()}.items():
        public, count = re.subn(r"(?m)^(\s*)" + key + r": [^\n]+",
                                lambda m: f"{m[1]}{key}: {value}", public)
        if count != 1:
            raise ValueError(f"unexpected public config field {key}")
    for key, seconds in [("leader_timeout", 1), ("reconnect_delay_min", 1), ("reconnect_delay_max", 5)]:
        public, count = re.subn(r"(?m)^(\s*)" + key + r":\s*\n\s*secs: \d+\s*\n\s*nanos: \d+",
                                lambda m: f"{m[1]}{key}:\n{m[1]}  secs: {seconds}\n{m[1]}  nanos: 0", public)
        if count != 1:
            raise ValueError(f"unexpected timer field {key}")
    return public


def launch(directory, args, cfg, public, observer, children, stack):
    env = {k: v for k, v in os.environ.items() if not k.startswith("BENCHMARK_")}
    env.update(TOKIO_WORKER_THREADS="2", CONSENSUS_ONLY="1", RUST_LOG="info",
               BENCHMARK_COHORT_START=str(directory / "start"), BENCHMARK_WARMUP_US="0",
               BENCHMARK_DURATION_US=str(args.duration * 10**6), BENCHMARK_DRAIN_US=str(args.drain * 10**6),
               BENCHMARK_INGRESS_US="10000", BENCHMARK_COHORT_OBSERVER="full",
               BENCHMARK_GLOBAL_RATE=str(args.rate), BENCHMARK_HONEST_ORIGINS=",".join(map(str, MEMBERS)),
               BENCHMARK_MEMBER_COUNT=str(len(MEMBERS)))
    env.pop("DELUGI_LOCAL_OMISSION_DIR", None)
    if args.publications:
        env.update(BENCHMARK_POPULATION_PROFILE="local-figure4-publications-v2",
                   DELUGI_LOCAL_OMISSION_DIR=str(directory / "omission"))
    for i in MEMBERS:
        routes = {}
        for j, node in enumerate(cfg["nodes"]):
            routes[node["metrics_address"]] = node["metrics_address_new"]
            routes[node["network_address"]] = (node["network_address_new"] if i == j
                                                else observer.proxy.addresses_by_source[i][j])
        local = directory / f"routed-{i}.yaml"
        local.write_text(re.sub(r"127\.0\.0\.1:\d+", lambda m: routes[m[0]], public))
        client = directory / f"client-{i}.yaml"
        client.write_text(f"load: {args.rate // len(MEMBERS)}\ntransaction_size: 302\ninitial_delay:\n  secs: 0\n  nanos: 0\n")
        command = [str(args.binary.resolve()), "run", "--authority", str(i),
                   "--committee-path", cfg["committee_path"], "--public-config-path", str(local),
                   "--private-config-path", cfg["private_config_paths"][i],
                   "--client-parameters-path", str(client)]
        log = stack.enter_context((directory / f"node-{i}.log").open("xb"))
        children.append(subprocess.Popen(command, cwd=directory, stdout=log, stderr=subprocess.STDOUT,
                        env=dict(env, BENCHMARK_COHORT_PATH=str(directory / f"cohort-{i}.jsonl"))))
    for _ in range(400):
        if any(c.poll() is not None for c in children):
            raise RuntimeError("premature Mysticeti exit")
        if all((directory / f"cohort-{i}.jsonl").exists() for i in MEMBERS):
            break
        time.sleep(.025)
    else:
        raise TimeoutError("cohort startup deadline")
    observer.start = time.monotonic()
    (directory / "start").touch()
    stop = time.monotonic() + args.duration + args.drain + .15
    while time.monotonic() < stop:
        if any(c.poll() is not None for c in children):
            raise RuntimeError("premature Mysticeti exit")
        time.sleep(.05)


def check_prefix(directory, counts, hashes):
    """Every available output must be a prefix of the longest output."""
    longest = max(range(len(counts)), key=counts.__getitem__)
    target = min(counts)
    if len(set(counts)) == 1:
        if len(set(hashes)) != 1:
            raise ValueError("ordered Mysticeti outputs disagree")
        return {"length": target, "sha256": hashes[0]}
    ordered = hashlib.sha256()
    observed = {0: ordered.hexdigest()}
    boundaries = set(counts)
    index = 0
    with (directory / f"cohort-{longest}.jsonl").open("rb") as source:
        for line in source:
            if line.startswith(b'{"event":"materialized"') and line.endswith(b"\n"):
                ordered.update(line.split(b'"request_id":"', 1)[1].split(b'"', 1)[0] + b"\n")
                index += 1
                if index in boundaries:
                    observed[index] = ordered.hexdigest()
    if any(observed[count] != expected for count, expected in zip(counts, hashes, strict=True)):
        raise ValueError("ordered Mysticeti output prefix mismatch")
    return {"length": target, "sha256": observed[target]}


def collect_origin(path, member, duration, drain, writer, rate=RATE, *, publications=False):
    tag = f'"origin":{member},'.encode()
    admissions, done = {}, {}
    enqueued = rejected = count = 0
    ordered = hashlib.sha256()
    with path.open("rb") as source:
        start = json.loads(next(source))
        epoch = start["window_start_us"]
        if (start["count"] != rate * duration // len(MEMBERS) or start["useful_bytes"] != 262
                or start["origin"] != member or start["window_end_us"] != epoch + duration * 10**6
                or start["observed_us"] != epoch + (duration + drain) * 10**6):
            raise ValueError("unexpected native cohort settings")
        if publications and (start.get("population_profile") != "local-figure4-publications-v2"
                or start.get("global_rate") != rate or start.get("origin_rank") != member
                or start.get("honest_origin_count") != len(MEMBERS)):
            raise ValueError("native publication observer and global arrivals required")
        for line in source:
            if not line.endswith(b"\n"):
                raise ValueError("truncated native journal")
            if line.startswith(b'{"event":"materialized"'):
                ordered.update(line.split(b'"request_id":"', 1)[1].split(b'"', 1)[0] + b"\n")
                count += 1
            if tag not in line or b'"sequence":' not in line:
                continue
            row = json.loads(line)
            req, event, t = row["request_id"], row["event"], row["elapsed_us"] - epoch
            if event == "admitted":
                if req in admissions or t < 0 or row["sequence"] != len(admissions):
                    raise ValueError("invalid admission")
                admissions[req] = t
            elif event == "native_enqueued":
                enqueued += 1
            elif event == "not_admitted":
                rejected += 1
            elif event == "materialized":
                if req not in admissions or req in done or t < admissions[req] or not row["origin_eligible"]:
                    raise ValueError("invalid origin output")
                done[req] = t
    for req, when in admissions.items():
        writer.writerow([member, when, done.get(req)])
    if len(admissions) > start["count"]:
        raise ValueError("too many admissions")
    for _ in range(start["count"] - len(admissions)):
        writer.writerow([member, None, None])
    # Keep raw origin rows and counts intact. The plot admits before load ends
    # and censors outputs at the end of drain, both with exclusive upper bounds.
    admission_end = start["window_end_us"] - epoch
    output_end = start["observed_us"] - epoch
    return count, ordered.hexdigest(), {"admitted": len(admissions), "completed": len(done),
                                        "late_admissions": sum(t >= admission_end for t in admissions.values()),
                                        "late_outputs": sum(t >= output_end for t in done.values()),
                                        "native_enqueued": enqueued, "ingress_not_enqueued": rejected}


def collect(directory, duration, drain, rate=RATE, *, publications=False):
    origins = directory / "origins.csv.gz"
    counts, hashes, stats = [], [], []
    with gzip.open(origins, "xt", newline="", compresslevel=2) as stream:
        writer = csv.writer(stream)
        writer.writerow(["origin", "admitted_us", "materialized_us"])
        for i in MEMBERS:
            count, ordered, population = collect_origin(directory / f"cohort-{i}.jsonl", i,
                                                        duration, drain, writer, rate, publications=publications)
            counts.append(count)
            hashes.append(ordered)
            stats.append(population)
    return {"output_counts": counts, "output_sha256": hashes, "origins": stats,
            "equal_full_sequences": len(set(hashes)) == 1,
            "prefix": check_prefix(directory, counts, hashes), "origins_sha256": digest(origins),
            "late_admissions": sum(x["late_admissions"] for x in stats),
            "late_outputs": sum(x["late_outputs"] for x in stats),
            "native_enqueued": sum(x["native_enqueued"] for x in stats),
            "ingress_not_enqueued": sum(x["ingress_not_enqueued"] for x in stats)}


def run(args):
    directory = args.output.resolve()
    result = {"status": "failed", "binary_sha256": digest(args.binary), "cli_sha256": digest(args.cli),
              "script_sha256": digest(Path(__file__)), "egress_mbps": EGRESS_MBPS, "rate": args.rate,
              "duration_s": args.duration, "drain_s": args.drain, "loss": args.loss, "seed": args.seed,
              "sender": 0, "fault_at_s": args.fault_at, "planned": args.duration * args.rate,
              "native_leaders": 2, "leader_timeout_ms": 1000, **synchronizer_settings(),
              "endpoint": "origin generator admission before batch flush to first local materialization"}
    if args.publications:
        result.update(publications=True, fault_end_s=args.fault_end, publication_kind="OWN_BLOCK",
                      publication_scope="first own payload-bearing block per remote peer, including DAG metadata",
                      useful_bytes=262, encoded_transaction_bytes=310, ingress_ms=10,
                      loss_script_sha256=digest(ROOT / "scripts/figure4_loss.py"),
                      git_head=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                      git_status=subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True).splitlines())
    result["regions"], result["source_order"], result["one_way_ms"] = regional_matrix()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    try:
        subprocess.run([str(args.cli.resolve()), "--protocol", "mysticeti-c", "--keygen",
                        str(directory), "--nodes", str(len(MEMBERS))], check=True, stdout=subprocess.DEVNULL)
        cfg = json.loads((directory / "config.json").read_text())
        public = configure((directory / "public-config.yaml").read_text())
        omission = directory / "omission"
        prepare_trial(omission, args)
        with ExitStack() as stack:
            for member in cfg["nodes"]:
                member["network_address_new"] = reserve(stack)
                member["metrics_address_new"] = reserve(stack)
            targets = [node["network_address_new"] for node in cfg["nodes"]]
            proxy = delay.DelayProxy(targets, 0, result["one_way_ms"], EGRESS_MBPS).start()
        children = []
        with ExitStack() as stack:
            stack.callback(proxy.close)
            observer = Experiment(proxy, omission, stack, publications=args.publications)
            with patch.object(delay, "delayed_stream", observer.wrap(delay.delayed_stream)):
                try:
                    launch(directory, args, cfg, public, observer, children, stack)
                finally:
                    observer.stopping = True
                    result["sessions_at_stop"] = len(proxy.records)
                    result["closed_before_stop"] = sum(bool(c.get("closed") or c.get("error"))
                                                       for c in proxy.records)
                    for child in children:
                        if child.poll() is None:
                            child.terminate()
                    for child in children:
                        try:
                            child.wait(timeout=4)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait()
                    proxy.close()
                    report = proxy.report()
                    save(directory / "proxy.json", report)
                    save(directory / "events.json", {"types": KINDS, "events": observer.events,
                         "errors": observer.errors, "counts": observer.stats,
                         "fields": ["seconds", "source", "destination", "message_type", "omitted", "references"]})
        pairs = {tuple(sorted((c["source_replica"], c["destination_replica"]))) for c in report["connections"]}
        expected = {(i, j) for i in MEMBERS for j in MEMBERS if i < j}
        if (observer.errors or result["sessions_at_stop"] != len(expected) or pairs != expected
                or result["closed_before_stop"] or any(c[k]["queue_capacity_waits"]
                    for c in report["connections"] for k in ("client_to_replica", "replica_to_client"))):
            raise ValueError("invalid session coverage, framing error or saturated delay queue")
        result["counts"] = observer.stats
        result["omissions"] = verify(omission)
        if args.publications:
            if observer.stats["dropped"] or any(event[4] for event in observer.events):
                raise ValueError("unexpected proxy impairment in native publication trial")
        elif any(observer.stats[k] != result["omissions"][k] for k in ("source", "during", "dropped")):
            raise ValueError("logical message counts disagree")
        result.update(collect(directory, args.duration, args.drain, args.rate, publications=args.publications))
        if digest(args.binary) != result["binary_sha256"] or digest(args.cli) != result["cli_sha256"]:
            raise ValueError("native build changed during run")
        result["status"] = "passed"
    except BaseException as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        save(directory / "summary.json", result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/release/mysticeti-c-native")
    parser.add_argument("--cli", type=Path, default=ROOT / "target/release/mysticeti-node")
    parser.add_argument("--duration", type=int, default=100)
    parser.add_argument("--rate", type=int, default=RATE)
    parser.add_argument("--drain", type=int, default=21)
    parser.add_argument("--loss", action="store_true")
    parser.add_argument("--seed", type=int, default=91)
    parser.add_argument("--fault-at", type=int, default=60)
    add_publication_options(parser)
    args = parser.parse_args()
    limit = 180 if args.publications else 100
    if args.delay_ms:
        parser.error("Mysticeti supports publication omission and control only")
    if not (0 < args.fault_at < args.duration <= limit and 0 < args.drain <= 21):
        parser.error(f"require 0 < fault-at < duration ≤ {limit} and 0 < drain ≤ 21")
    if not 0 < args.rate <= RATE or args.rate % len(MEMBERS):
        parser.error(f"rate must be a positive multiple of {len(MEMBERS)} up to {RATE}")
    os.umask(0o077)
    run(args)


if __name__ == "__main__":
    main()

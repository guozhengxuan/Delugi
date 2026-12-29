#!/usr/bin/env python3
"""Drive independent Commit Moonshot validators through their local, receipt-verified CLI."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import struct
import sqlite3
import subprocess
import sys
import tempfile
import time

from baselines import raptr_artifacts
from cohort_store import CohortDatabase
from compact_campaign import arrival_offset_us, integer, origin_plan
from counterpart_artifacts import digest, verify_receipt
from evaluation_parameters import transport as validate_transport
import moonshot_budget
from run_raptr_shared_local import atomic_json, clock_us, unused_addresses
from run_raptr_sustained import traffic_windows
from stage_summary import LEADER, OriginStages


PROFILE = "commit-moonshot"
CASES = ("healthy", "silent-first-leader")
LANE_SCHEMA = "simpleit-mempool-threshold-v1"
DEFAULT_LANE_BYTES = 65536


def controls(nodes, rate, duration_ms, drain_ms, useful_bytes, delta_ms, max_block_txs=None, case="healthy",
             view_timeout_multiplier=3, transport=None, max_wire_bytes=moonshot_budget.DEFAULT_WIRE_BYTES,
             *, max_block_bytes=None, dissemination="local", forward_interval_ms=None,
             lane_batch_bytes=None, lane_delay_ms=None, lane_verification_workers=None, lane_queue_capacity=None):
    if case not in CASES:
        raise ValueError("unsupported Moonshot qualification case")
    integer(nodes, 4, 50, "committee size")
    if nodes % 3 != 1 and nodes != 50:
        raise ValueError("Moonshot requires a committee of 3f+1 or the n=50, f=16, q=34 extension")
    integer(duration_ms, 1, 60000, "measurement ms")
    integer(drain_ms, 0, 15000, "drain ms")
    integer(useful_bytes, 1, 4096, "useful transaction bytes")
    integer(delta_ms, 1, 60000, "Delta ms")
    integer(view_timeout_multiplier, 1, 60000, "view timeout multiplier")
    transport = validate_transport({} if transport is None else transport)
    limits = {k: v for k, v in (("max_block_bytes", max_block_bytes), ("max_block_txs", max_block_txs))
              if v is not None}
    budget, transport = moonshot_budget.resolve(nodes, useful_bytes, limits, max_wire_bytes, transport)
    if dissemination == "simpleit":
        # Consensus still orders Moonshot proposals,
        # whose byte budget applies to the encoded certified lane tips.
        if nodes > 31 or case != "healthy" or drain_ms != 5000:
            raise ValueError("Simple-IT lanes require healthy n=3f+1 up to 31 nodes and 5 s adaptive drain")
        if max_block_txs is not None or forward_interval_ms is not None:
            raise ValueError("Simple-IT lanes do not use max_block_txs or forward_interval_ms")
        lanes = dict(
            queue_capacity=integer(4096 if lane_queue_capacity is None else lane_queue_capacity,
                                   1, 1_000_000, "lane_queue_capacity"),
            batch_bytes=integer(DEFAULT_LANE_BYTES if lane_batch_bytes is None else lane_batch_bytes,
                                useful_bytes + moonshot_budget.REQUEST_IDENTITY_BYTES, 1024**2, "lane_batch_bytes"),
            delay_ms=integer(0 if lane_delay_ms is None else lane_delay_ms, 0, 1000, "lane_delay_ms"))
        if lane_verification_workers is not None:
            lanes["verification_workers"] = integer(lane_verification_workers, 0, 3, "lane_verification_workers")
        item = useful_bytes + moonshot_budget.REQUEST_IDENTITY_BYTES
        if budget["max_block_bytes"] < nodes * 52:
            raise ValueError("Moonshot proposal budget cannot fit the full lane cut")
        if (lanes["batch_bytes"] // item) * (item + 8) + 256 > max_wire_bytes:
            raise ValueError("Moonshot lane header exceeds max_wire_bytes")
        forwarding = {"dissemination": dissemination, "lanes": lanes}
    else:
        if any(x is not None for x in (lane_batch_bytes, lane_delay_ms, lane_verification_workers, lane_queue_capacity)):
            raise ValueError("lane options require Simple-IT lanes")
        forwarding = {"dissemination": dissemination}
        if forward_interval_ms is not None:
            forwarding["forward_interval_ms"] = forward_interval_ms
        forwarding = moonshot_budget.dissemination(forwarding)
    active = list(range(nodes)) if case == "healthy" else list(range(1, nodes))
    return {
        "profile": PROFILE,
        "case": case,
        "nodes": nodes,
        "f": (nodes - 1) // 3,
        "quorum": nodes - (nodes - 1) // 3,
        "active": active,
        "withheld_leader": 0 if case == "silent-first-leader" else None,
        "delta_ms": delta_ms,
        "view_timeout_multiplier": view_timeout_multiplier,
        "view_timeout_ms": delta_ms * view_timeout_multiplier,
        **moonshot_budget.native_limit(budget),
        **forwarding,
        "transport": transport,
        "max_wire_bytes": max_wire_bytes,
        "useful_bytes": useful_bytes,
        "workload_payload_bytes": moonshot_budget.REQUEST_IDENTITY_BYTES + useful_bytes,
        "drain_ms": drain_ms,
        "allocation": origin_plan(rate, duration_ms * 1000, nodes, active),
        "network": {"bind": "127.0.0.1", "added_one_way_ms": 0, "egress_mbps": None},
    }


def scheduled_request(run_id, origin, sequence, useful_bytes, offset_us):
    # Bind each request to one run, origin and sequence, even with a one-byte body.
    identity = b"DLG-MS01" + bytes.fromhex(run_id) + struct.pack("<IQ", origin, sequence)
    seed = hashlib.sha256(identity).digest()
    payload = (seed * ((useful_bytes + len(seed) - 1) // len(seed)))[:useful_bytes]
    native_payload = identity + payload
    return {
        "origin": origin,
        "sequence": sequence,
        "offset_us": offset_us,
        "request_id": hashlib.sha256(native_payload).hexdigest(),
        "payload_hex": native_payload.hex(),
    }


def write_origin_ingress(directory, run_id, settings, origin):
    """Produce the same canonical schedule on an origin or the controller."""
    plan = settings["allocation"]
    counts = plan["counts"]
    if type(origin) is not int or not 0 <= origin < len(counts) or len(bytes.fromhex(run_id)) != 32:
        raise ValueError("invalid Moonshot ingress owner or run ID")
    count = counts[origin]
    path = directory / "ingress" / f"{origin}.jsonl"
    if count * (2 * settings["useful_bytes"] + 296) > shutil.disk_usage(directory).free:
        raise ValueError("insufficient storage for the selected origin ingress")
    with path.open("xb") as stream:
        for sequence in range(count):
            offset = arrival_offset_us(plan, origin, sequence)
            row = scheduled_request(run_id, origin, sequence, settings["useful_bytes"], offset)
            stream.write(json.dumps(row, separators=(",", ":")).encode() + b"\n")
    return {"origin": origin, "path": str(path), "sha256": digest(path), "count": count}


def write_ingress(directory, run_id, settings):
    if len(bytes.fromhex(run_id)) != 32:
        raise ValueError("expected a 32-byte run ID")
    plan = settings["allocation"]
    estimate = plan["total_requests"] * (2 * settings["useful_bytes"] + 296)
    if estimate > shutil.disk_usage(directory).free:
        raise ValueError("insufficient local storage for the selected ingress files")
    destination = directory / "ingress"
    destination.mkdir()
    return [write_origin_ingress(directory, run_id, settings, i) for i in range(len(plan["counts"]))]


def launch(cli, config_path, replica, directory, processes, *, env=None):
    command = [str(cli), "--protocol", PROFILE, "--config", str(config_path), "--id", str(replica)]
    entry = {"id": replica, "argv": command}
    log = (directory / f"node-{replica}.log").open("xb")
    try:
        process = subprocess.Popen(
            command, cwd=directory, stdin=subprocess.DEVNULL, stdout=log,
            stderr=subprocess.STDOUT, start_new_session=True, env=env,
        )
    finally:
        log.close()
    group = raptr_artifacts.OwnedGroup(process)
    processes[replica] = (process, group)
    group.verify_start()
    entry["pid"] = process.pid
    return entry


def wait_for_files(files, processes, deadline, *, allow_clean_exit=False):
    pending = set(files)
    while pending:
        pending = {path for path in pending if not path.is_file()}
        for replica, (process, _) in processes.items():
            status = process.poll()
            if status is not None and (status != 0 or not allow_clean_exit):
                raise RuntimeError(f"replica {replica} exited with status {status}")
        if not pending:
            return
        if time.monotonic() > deadline:
            raise TimeoutError("missing native evidence: " + ", ".join(str(p) for p in sorted(pending)))
        time.sleep(0.025)


def run_json_cli(arguments, directory, name, timeout, *, env=None):
    stdout = directory / f"{name}.stdout"
    stderr = directory / f"{name}.stderr"
    with stdout.open("xb") as out, stderr.open("xb") as err:
        subprocess.run(arguments, stdout=out, stderr=err, check=True, timeout=timeout, cwd=directory, env=env)
    return json.loads(stdout.read_bytes())


def bind_lane_keys(keys, members, settings):
    """Check the fresh local dealer output without copying secrets into the run record."""
    def read(path):
        mode = path.lstat().st_mode
        if not stat.S_ISREG(mode) or stat.S_IMODE(mode) != 0o600:
            raise ValueError(f"expected a 0600 threshold key file at {path.name}")
        return path.read_bytes()

    raw = read(keys / "threshold-public.json")
    public = json.loads(raw)
    if public.get("schema") != LANE_SCHEMA or public.get("members") != sorted(members):
        raise ValueError("Simple-IT threshold public committee mismatch")
    fingerprint = hashlib.sha256(raw).hexdigest()
    for member in members:
        secret = json.loads(read(keys / f"threshold-{member}.json"))
        if (secret.get("schema") != LANE_SCHEMA or secret.get("signer") != member
                or secret.get("public_sha256") != fingerprint):
            raise ValueError("Simple-IT threshold share identity mismatch")
    return dict(settings, lanes=dict(settings["lanes"], public_sha256=fingerprint))


def native_configuration(settings, directory, run_id, members, addresses, ingress, *, relative_paths=False):
    # Remote validators all use their own private working directory. Relative
    # names let an offline verifier replay a collected directory without edits.
    if settings.get("dissemination") == "simpleit":
        if settings["lanes"].get("remote", False) is not relative_paths:
            raise ValueError("Moonshot lanes are local only unless explicitly bound to a remote committee")
        if settings["lanes"].get("public_sha256") != digest(directory / "keys" / "threshold-public.json"):
            raise ValueError("Simple-IT public key changed after generation")
        forwarding = {"dissemination": "simpleit", "lanes": settings["lanes"]}
    else:
        forwarding = moonshot_budget.dissemination(settings)
    directory = Path(".") if relative_paths else directory
    nodes = []
    for i, (key, address, source) in enumerate(zip(members, addresses, ingress, strict=True)):
        observer = directory / f"observer-{i}"
        if not relative_paths:
            observer.mkdir()
        nodes.append({
            "id": i,
            "address": address,
            "public_key": key,
            "key_path": str(directory / "keys" / f"node-{i}.json"),
            "ingress_path": f"ingress/{i}.jsonl" if relative_paths else source["path"],
            "ingress_sha256": source["sha256"],
            "observer_dir": str(observer),
        })
    return {
        "schema": "commit-moonshot-local-v1",
        "protocol": PROFILE,
        "run_id": run_id,
        "nodes": nodes,
        "active": settings["active"],
        "arm_path": str(directory / "arm.json"),
        "delta_ms": settings["delta_ms"],
        "view_timeout_multiplier": settings["view_timeout_multiplier"],
        **{key: settings[key] for key in ("max_block_bytes", "max_block_txs") if key in settings},
        **forwarding,
        "transport": settings["transport"],
        "max_wire_bytes": settings["max_wire_bytes"],
        "useful_bytes": settings["useful_bytes"],
        "duration_us": settings["allocation"]["duration_us"],
        "drain_us": settings["drain_ms"] * 1000,
        "total_rate": settings["allocation"]["rate_tps"],
    }


def check_native_proof_counts(directory, run_id, settings, verified):
    """Bind the reducer's proof/fault labels to the native-verified evidence bytes."""
    active = set(settings["active"])
    routes = ("explicit", "chained", "ancestor_of_explicit", "ancestor_of_chained")
    witness = []
    for replica in sorted(active):
        bound = verified[str(replica)]
        path = directory / f"observer-{replica}" / "evidence.json"
        if digest(path) != bound["evidence_sha256"]:
            raise ValueError("native evidence changed after replay")
        if bound.get("verified_proof_summaries") is True:
            # Current replay verifies these against every block proof and TC.
            # Avoid loading a second copy of all inline transactions in Python.
            if any(tc["view"] == 1 for tc in bound["timeout_certificates"]):
                witness.append(replica)
            continue
        evidence = json.loads(path.read_bytes())
        if (evidence["schema"], evidence["run_id"], evidence["observer"]) != (
            "commit-moonshot-evidence-v1", run_id, replica
        ):
            raise ValueError("native evidence observer identity mismatch")
        counts = dict.fromkeys(routes, 0)
        for record in evidence["committed_blocks"]:
            counts[record["proof"]["proof_kind"]] += 1
        if counts != bound["proof_counts"] or sum(counts.values()) != bound["blocks"]:
            raise ValueError("signed proof counts disagree with native committed records")
        timeouts = []
        for tc in evidence["retained_timeout_certificates"]:
            signers = [msg["voter"] for msg in tc["timeouts"]]
            if (len(set(signers)) != len(signers) or len(signers) < settings["quorum"]
                    or not set(signers) <= active or any(msg["view"] != tc["view"] for msg in tc["timeouts"])):
                raise ValueError("native timeout has an invalid signer or view")
            timeouts.append({
                "view": tc["view"], "signers": signers,
                "highest_locked_view": max(msg["high_qc"]["view"] for msg in tc["timeouts"]),
            })
        if timeouts != bound["timeout_certificates"]:
            raise ValueError("signed timeout summaries disagree with native certificates")
        if any(tc["view"] == 1 for tc in timeouts):
            witness.append(replica)
    if settings["case"] == "silent-first-leader" and not witness:
        raise ValueError("no verified timeout certificate for the omitted first leader")
    return witness


def check_forwarding(stats, admitted, width):
    """Check signed fanout counts, including a possible partial batch at freeze."""
    fields = ("sent_batches", "sent_requests", "received_batches",
              "inserted_requests", "already_known", "rejected_batches")
    if not isinstance(stats, dict) or any(type(stats.get(k)) is not int or stats[k] < 0 for k in fields):
        raise ValueError("invalid Moonshot forwarding counters")
    cap = 65536 // width
    received = stats["inserted_requests"] + stats["already_known"]
    if not (0 <= admitted - stats["sent_requests"] < cap
            and stats["sent_batches"] <= stats["sent_requests"] <= stats["sent_batches"] * cap
            and stats["received_batches"] <= received <= stats["received_batches"] * cap):
        raise ValueError("inconsistent Moonshot forwarding batch counts")


def check_lane_metrics(metrics, signer, lanes):
    """A stalled trial can legitimately have no completed certificates or outputs."""
    if not isinstance(metrics, dict):
        raise ValueError("missing signed Moonshot lane metrics")
    crypto = metrics.get("crypto")
    if (not isinstance(crypto, dict) or crypto.get("schema") != "autobahn-threshold-v1"
            or not signer or crypto.get("signer") != signer
            or crypto.get("public_sha256") != lanes["public_sha256"]):
        raise ValueError("Moonshot lane metrics disagree with signer or public keys")
    if ("verification_workers" in lanes and
            metrics.get("verification_workers") != lanes["verification_workers"]):
        raise ValueError("Moonshot verification workers differ from configuration")
    if "queue_capacity" in lanes:
        integer(metrics.get("peak_queued"), 0, lanes["queue_capacity"], "peak_queued")
        for name in ("limit_drops", "unresolved_lookahead"):
            integer(metrics.get(name), 0, 0, name)
    if metrics.get("limit_drops", 0) != 0 or metrics.get("unresolved_lookahead", 0) != 0:
        raise ValueError("Moonshot lane verification or lookahead capacity exceeded")
    phases = crypto.get("phases")
    counters = [metrics.get(name) for name in ("headers", "votes", "cuts", "expanded", "repairs")]
    for phase in ("availability", "prepare"):
        if not isinstance(phases, dict) or not isinstance(phases.get(phase), dict):
            raise ValueError("missing Moonshot lane threshold phase")
        counters.extend(phases[phase].get(name)
                        for name in ("sign", "verify_share", "combine", "verify_certificate"))
    if any(type(count) is not int or count < 0 for count in counters):
        raise ValueError("invalid Moonshot lane counters")


def lane_progress(batches, admissions, cutoff):
    """Count FIFO prefixes by the signed local cutoff, excluding work during shutdown."""
    sent = batched = certified = previous = 0
    for batch in batches:
        count = batch["requests"]
        created = batch["created_us"]
        proof = batch["certified_us"]
        if (type(count) is not int or count < 1 or sent + count > len(admissions)
                or type(created) is not int or created < previous or admissions[sent + count - 1] > created
                or (proof is not None and (type(proof) is not int or proof < created))):
            raise ValueError("invalid Moonshot batch timing or FIFO coverage")
        sent += count
        previous = created
        if created <= cutoff:
            batched += count
        if proof is not None and proof <= cutoff:
            certified += count
    return dict(batched=batched, unbatched=len(admissions) - batched,
                locally_certified=certified, batched_after_cutoff=sent - batched)


def signed_measurements(directory, replica, arm, receipt, settings):
    path = directory / f"observer-{replica}" / "final.json"
    if digest(path) != receipt["final_sha256"]:
        raise ValueError("native final receipt changed after replay")
    body = json.loads(path.read_bytes())["body"]
    measured = body["measurements"]
    cutoff = measured["traffic_windows"].get("after_shutdown", {}).get("target_us", arm["freeze_us"])
    if cutoff != arm["freeze_us"] and not (settings["drain_ms"] == 5000 and
            arm["measurement_end_us"] <= cutoff < arm["freeze_us"]):
        raise ValueError("invalid Moonshot drain cutoff")
    if (body["observer"] != replica or not body["active"] or body["run_id"] != arm["run_id"]
            or body["finalized_us"] < cutoff or receipt["admitted"] != len(measured["admitted_us"])
            or arm["measurement_end_us"] - arm["epoch_us"] != settings["allocation"]["duration_us"]
            or arm["freeze_us"] - arm["measurement_end_us"] != settings["drain_ms"] * 1000):
        raise ValueError("signed Moonshot measurement identity or boundary mismatch")
    if not measured["traffic_windows"]:
        raise ValueError("native TCP measurement requires signed traffic snapshots")
    traffic = traffic_windows(
        {"epoch_us": arm["epoch_us"], "deadline_us": cutoff,
         "traffic_windows": measured["traffic_windows"]},
        {"measurement_duration_ms": settings["allocation"]["duration_us"] // 1000},
    )
    # Older binaries ignore unknown config keys. Require positive evidence of
    # which adapter ran, even on an observer with no scheduled transactions.
    stats = measured.get("forwarding")
    lane_metrics = body.get("lane_metrics")
    if ((stats is not None) != (settings.get("dissemination") == "shared")
            or (lane_metrics is not None) != (settings.get("dissemination") == "simpleit")):
        raise ValueError("signed Moonshot dissemination mode mismatch")
    if lane_metrics is not None:
        check_lane_metrics(lane_metrics, body["public_key"], settings["lanes"])
        traffic["lane_metrics"] = lane_metrics
        traffic["lane_progress_at_cutoff"] = lane_progress(
            lane_metrics["batches"], measured["admitted_us"], cutoff)
    if stats is not None:
        check_forwarding(stats, len(measured["admitted_us"]), settings["workload_payload_bytes"])
        peers = measured["traffic_windows"]["after_shutdown"]["counters"]["peers"]
        layers = [peer["layers"].get("Dissemination", {}) for peer in peers.values()]
        scheduled = sum(layer.get("scheduled_payload_bytes", 0) for layer in layers)
        expected_bytes = stats["sent_requests"] * settings["workload_payload_bytes"]
        if (set(peers) != {str(i) for i in range(settings["nodes"]) if i != replica}
                or any(layer.get("scheduled_payload_bytes", 0) != expected_bytes or
                       layer.get("scheduled_frames", 0) != stats["sent_batches"] for layer in layers)):
            raise ValueError("signed Moonshot forwarding counters disagree with transport")
        traffic["forwarding"] = dict(stats,
            unsent_at_freeze=len(measured["admitted_us"]) - stats["sent_requests"],
            scheduled_payload_bytes=scheduled,
            frame_bytes_written=sum(layer.get("data_bytes_written", 0) for layer in layers))
    return measured["admitted_us"], traffic, measured.get("role_timing")


class LeaderDiagnostics:
    """Compact local counters over verified committed blocks, including empty blocks.

    Block fill counts each block at its proposer only. Uncommitted drafts
    are absent. The transaction sums split the common Await proposal interval
    on the same deduplicated cohort. No timestamps cross observer clocks.
    """

    def __init__(self, replica, settings, arm, traffic=None):
        self.replica = replica
        self.nodes = settings["nodes"]
        self.start, self.end = arm["epoch_us"], arm["measurement_end_us"]
        self.window_start = self.start + settings.get("warmup_us", 0)
        self.item = settings["workload_payload_bytes"] + moonshot_budget.BINCODE_LENGTH_BYTES
        self.limit = (settings["max_block_txs"] if "max_block_txs" in settings
                      else settings["max_block_bytes"] // self.item)
        self.window_blocks = self.first_output = self.last_output = 0
        self.blocks = self.window_selections = self.empty = self.full = self.entries = 0
        self.committed_blocks = self.block_latency_us = 0
        self.historical_selection = False
        self.peak_pending = self.block_build_us = 0
        self.covered = self.wait_us = self.build_us = 0
        self.lanes = settings.get("dissemination") == "simpleit"
        self.shared = self.lanes or settings.get("dissemination") == "shared"
        self.forwarding = (traffic or {}).get("forwarding")
        self.own_inclusions = self.remote_inclusions = self.remote_validated = 0

    def block(self, row):
        # Count the complete chain on this observer, separately from the
        # subset of committed blocks this origin produced.
        if self.window_start <= row["observed_us"] < self.end:
            if not self.window_blocks:
                self.first_output = row["observed_us"]
            self.last_output = row["observed_us"]
            self.window_blocks += 1
        selection = row.get("selection")
        if selection is None:
            if (row["view"] - 1) % self.nodes == self.replica:
                self.historical_selection = True
            return  # historical signed ledger or another origin
        start, pending = selection["start_us"], selection["pending"]
        signed, committed = row.get("proposal_us"), row.get("commit_us")
        entries = len(row["request_ids"])
        if (any(type(x) is not int for x in (start, pending, signed, committed))
                or (row["view"] - 1) % self.nodes != self.replica
                or not self.start <= start <= signed <= committed <= row["observed_us"]
                or (self.lanes and not 0 <= pending <= self.nodes)
                or (not self.lanes and entries > min(pending, self.limit))):
            raise ValueError("inconsistent signed Moonshot proposal selection")
        # Count each committed block once at its proposer, including empty
        # blocks. Never subtract timestamps observed by different replicas.
        if self.window_start <= signed < self.end:
            self.committed_blocks += 1
            self.block_latency_us += committed - signed
        if start < self.window_start:
            return
        self.blocks += 1
        self.window_selections += start < self.end
        # A lane tip can expand to many requests through its certified ancestors.
        self.full += not self.lanes and entries == self.limit
        self.empty += entries == 0
        self.entries += entries
        self.peak_pending = max(self.peak_pending, pending)
        self.block_build_us += signed - start

    def request(self, row, admitted):
        own = (row["view"] - 1) % self.nodes == self.replica
        if own:
            self.own_inclusions += 1
        else:
            self.remote_inclusions += 1
        validated = row.get("validated_proposal_us")
        if validated is not None:
            if (not self.shared or own or row.get("proposal_us") is not None or admitted is None
                    or type(validated) is not int or type(row.get("commit_us")) is not int
                    or not admitted <= validated <= row["commit_us"] <= row["observed_us"]):
                raise ValueError("invalid Moonshot remote proposal boundary")
            self.remote_validated += 1
        if (selection := row.get("selection")) is not None:
            if admitted is None or not admitted <= selection["start_us"]:
                raise ValueError("Moonshot selection before admission")
            self.covered += 1
            self.wait_us += selection["start_us"] - admitted
            self.build_us += row["proposal_us"] - selection["start_us"]
        # Both values are measured at this observer. An ancestor recovered
        # from BlockData alone has no proposal boundary and stays uncovered.
        return validated if self.shared and not own else row.get("proposal_us")

    def attach(self, report):
        if not self.historical_selection:
            report["proposer_block_commit"] = dict(
                blocks=self.committed_blocks, sum_us=self.block_latency_us)
        if self.shared:
            if self.own_inclusions + self.remote_inclusions != report["completed"]:
                raise ValueError("Moonshot inclusion counts differ from origin completions")
            inclusions = dict(
                own_proposer=self.own_inclusions, other_proposer=self.remote_inclusions,
                other_proposer_validated=self.remote_validated)
            if self.lanes:
                report["simpleit_dissemination"] = inclusions
            else:
                report["shared_dissemination"] = dict(inclusions, forwarding=self.forwarding)
        if not self.blocks:
            return
        if self.covered > report["covered"] or (self.covered == report["covered"] and
                self.wait_us + self.build_us != report["stages"][0]["sum_us"]):
            raise ValueError("Moonshot leader timings disagree with Await proposal")
        occupancy = (dict(schema="moonshot-lane-leader-path-v1", own_expanded_requests=self.entries,
                          own_without_requests=self.empty, peak_pending_tips=self.peak_pending)
                     if self.lanes else
                     dict(schema="moonshot-leader-path-v1", own_empty=self.empty, own_full=self.full,
                          own_entries=self.entries, entry_bytes=self.item, capacity_entries=self.limit,
                          peak_pending=self.peak_pending))
        report["leader_path"] = dict(
            **occupancy,
            observer_window_blocks=self.window_blocks,
            observer_window_span_us=self.last_output - self.first_output,
            own_blocks=self.blocks, own_selected_in_window=self.window_selections,
            block_build_sign_sum_us=self.block_build_us, covered=self.covered,
            queue_and_rotation_sum_us=self.wait_us, construction_and_signing_sum_us=self.build_us)


def stage_report(replica, stage_run_id, samples, role_timing, diagnostics=None):
    """Await proposal includes any dissemination up to local signing or remote validation.

    A missing boundary excludes only the stage breakdown. The common origin
    completion clock still measures verified materialization after admission.
    """
    summary = OriginStages(PROFILE, replica, stage_run_id, LEADER)
    for admitted, done, proposal, commit in samples:
        summary.add(admitted, done, [proposal, commit])
    report = summary.report()
    if diagnostics is not None:
        diagnostics.attach(report)
    if role_timing is not None:
        report["role_timing"] = role_timing
    return report


def replica_stages(directory, replica, stage_run_id, arm, receipt, settings, ingress_sha256, *,
                   evidence=None, local_checks=None):
    """After native replay, stream this validator's signed output and retain only its own workload."""
    admissions, traffic, role_timing = signed_measurements(directory, replica, arm, receipt, settings)
    ingress = directory / "ingress" / f"{replica}.jsonl"
    ledger = directory / f"observer-{replica}" / "output.jsonl"
    if digest(ingress) != ingress_sha256 or digest(ledger) != receipt["output_sha256"]:
        raise ValueError("Moonshot input or verified output changed before replica aggregation")
    count = settings["allocation"]["counts"][replica]
    warmup = settings.get("warmup_us", 0)
    skip = 0
    origin = {}
    with ingress.open("rb") as stream:
        for sequence, line in enumerate(stream):
            row = json.loads(line)
            if ((row["origin"], row["sequence"]) != (replica, sequence)
                    or row["offset_us"] != arrival_offset_us(settings["allocation"], replica, sequence)):
                raise ValueError("incorrect Moonshot origin schedule")
            skip += int(row["offset_us"] < warmup)
            origin[row["request_id"]] = sequence
            if local_checks is not None and sequence < len(admissions):
                local_checks.admit(row["request_id"], admissions[sequence])
    if len(origin) != count or len(admissions) > count:
        raise ValueError("unexpected Moonshot replica admission population")
    # Deduplicate by first verified appearance, even if its timing is incomplete.
    diagnostics = LeaderDiagnostics(replica, settings, arm, traffic)
    outputs = {}
    prefix = []
    previous = arm["epoch_us"]
    with ledger.open("rb") as stream:
        for ordinal, line in enumerate(stream):
            row = json.loads(line)
            if row["ordinal"] != ordinal or row["run_id"] != arm["run_id"]:
                raise ValueError("unexpected Moonshot replica ledger")
            if evidence is not None:
                from replica_evidence import fingerprint
                if row["observed_us"] < previous:
                    raise ValueError("regressing Moonshot output clock")
                previous = row["observed_us"]
                prefix.append(fingerprint([row["view"], row["block_id"], row["request_ids"]]))
                if local_checks is not None:
                    local_checks.observe(ordinal, row["observed_us"])
            if row["observed_us"] > arm["freeze_us"]:
                continue
            diagnostics.block(row)
            for rid in row["request_ids"]:
                seq = origin.get(rid)
                if seq is not None and seq not in outputs:
                    proposal = None
                    if seq >= skip:
                        proposal = diagnostics.request(row, admissions[seq] if seq < len(admissions) else None)
                    outputs[seq] = (row["observed_us"], proposal, row.get("commit_us"))
    if evidence is not None:
        from replica_evidence import summarize
        if len(prefix) != receipt["blocks"]:
            raise ValueError("Moonshot signed block count differs")
        body = json.loads((directory/f"observer-{replica}"/"final.json").read_bytes())["body"]
        cutoff = body["measurements"]["traffic_windows"]["after_shutdown"]["target_us"]
        ledger_info = dict(window_start_us=arm["epoch_us"], window_end_us=arm["measurement_end_us"],
                           observed_us=cutoff, batch_ready_available=False)
        def timed():
            for key, seq in origin.items():
                yield dict(origin=replica, sequence=seq, request_id=key, useful_bytes=settings["useful_bytes"],
                           scheduled_us=arm["epoch_us"] + arrival_offset_us(settings["allocation"], replica, seq),
                           admitted_us=admissions[seq] if seq < len(admissions) else None,
                           materialized_us=outputs.get(seq, (None,))[0])
        evidence.update(traffic=traffic, report=summarize(PROFILE, stage_run_id, replica, ledger_info, timed(),
            prefix, binding=receipt["final_sha256"], size=settings["useful_bytes"], count=count, warmup_us=warmup))
    return stage_report(replica, stage_run_id, (
        (admissions[seq] if seq < len(admissions) else None, *outputs.get(seq, (None, None, None)))
        for seq in range(skip, count)
    ), role_timing, diagnostics)


def cohort_summary(db, path, settings, arms):
    """Populate the same exact, censor-aware origin cohort used by the other adapters."""
    ledgers = {i: {"window_start_us": a["epoch_us"], "window_end_us": a["measurement_end_us"],
                   "observed_us": a["freeze_us"], "batch_ready_available": False, "output_index_base": 0}
               for i, a in arms.items()}
    useful = settings["useful_bytes"]

    def rows(i, stream):
        if stream == "requests":
            for rid, sequence, planned, admitted, done in db.execute(
                    "SELECT id,sequence,planned_us,admitted_us,done FROM expected WHERE origin=? ORDER BY sequence", (i,)):
                yield {"origin": i, "sequence": sequence, "request_id": rid, "useful_bytes": useful,
                       "scheduled_us": planned, "admitted_us": admitted, "materialized_us": done}
        elif stream == "outputs":
            for rid, origin, ordinal, done in db.execute(
                    """SELECT id,origin,ordinal,seen.done FROM seen JOIN expected USING(id)
                       WHERE observer=? AND seen.done<=? ORDER BY ordinal""", (i, arms[i]["freeze_us"])):
                yield {"origin": origin, "request_id": rid, "useful_bytes": useful,
                       "output_index": ordinal, "materialized_us": done}
        elif stream == "batches":
            for block, count, done in db.execute("SELECT block_id,count,done FROM blocks WHERE observer=?", (i,)):
                yield {"exact_batch_id": block, "payload_bytes": count * settings["workload_payload_bytes"],
                       "materialized_us": done}

    cohort = CohortDatabase(path, ledgers)
    try:
        cohort.ingest(rows)
        result = cohort.summarize()
        result["unadmitted"] = result["scheduled"] - result["admitted"]
        result["admitted_unfinished"] = result["admitted"] - result["completed"]
        result["window"]["m_out_boundary"] = "inline block transaction bytes including the 52-byte request identity"
        return result
    finally:
        cohort.close()


def reduce_verified_ledgers(directory, run_id, settings, arm, ingress, verified, *, sqlite_path=None,
                            observer_arms=None, require_measurements=False, stage_run_id=None):
    """Reduce materialization only after native signed replay has bound each output file."""
    active = settings["active"]
    if set(verified) != {str(i) for i in active}:
        raise ValueError("native replay returned an unexpected observer cohort")
    arms = {i: arm for i in active} if observer_arms is None else observer_arms
    measured = any("final_sha256" in receipt for receipt in verified.values())
    needs_signed = require_measurements or measured or observer_arms is not None
    if set(arms) != set(active) or (needs_signed and not all(
            "final_sha256" in receipt for receipt in verified.values())):
        raise ValueError("missing observer arms or signed Moonshot measurements")
    if sorted(source["origin"] for source in ingress) != list(range(settings["nodes"])):
        raise ValueError("incomplete ingress origin population")
    traffic, role_timings = {}, {}
    sqlite_path = Path(sqlite_path or (directory / "qualified-output.sqlite"))
    with sqlite_path.open("xb"):
        pass
    with closing(sqlite3.connect(sqlite_path)) as db, db:
        db.executescript("""
            PRAGMA cache_size=-16384;
            PRAGMA temp_store=FILE;
            CREATE TABLE expected (id TEXT PRIMARY KEY, origin INTEGER, sequence INTEGER, planned_us INTEGER,
                                    admitted_us INTEGER, done INTEGER, proposal_us INTEGER, commit_us INTEGER);
            CREATE UNIQUE INDEX by_origin ON expected(origin,sequence);
            CREATE TABLE canonical (ordinal INTEGER PRIMARY KEY, digest TEXT);
            CREATE TABLE seen (observer INTEGER, id TEXT, ordinal INTEGER, done INTEGER,
                               PRIMARY KEY(observer,id)) WITHOUT ROWID;
            CREATE TABLE blocks (observer INTEGER, block_id TEXT, count INTEGER, done INTEGER);
            CREATE TABLE local_latency (observer INTEGER, sample_us INTEGER, in_window INTEGER);
        """)
        cutoffs = {}
        for source in ingress:
            i = source["origin"]
            count = settings["allocation"]["counts"][i]
            if source["count"] != count:
                raise ValueError("unexpected scheduled origin count")
            if digest(source["path"]) != source["sha256"]:
                raise ValueError("controller ingress changed after arming")
            admissions = []
            if measured and i in arms:
                if arms[i]["run_id"] != run_id:
                    raise ValueError("observer arm belongs to another run")
                admissions, traffic[str(i)], role_timings[i] = signed_measurements(
                    directory, i, arms[i], verified[str(i)], settings)
                body = json.loads((directory/f"observer-{i}"/"final.json").read_bytes())["body"]
                cutoffs[i] = body["measurements"]["traffic_windows"]["after_shutdown"]["target_us"]
                if len(admissions) > count:
                    raise ValueError("admissions exceed the scheduled population")
            previous = 0
            sequence = 0
            with Path(source["path"]).open("rb") as stream:
                for line in stream:
                    row = json.loads(line)
                    if ((row["origin"], row["sequence"]) != (i, sequence)
                            or row["offset_us"] != arrival_offset_us(settings["allocation"], i, sequence)):
                        raise ValueError("unexpected ingress origin, sequence or planned arrival")
                    planned_us = arms[i]["epoch_us"] + row["offset_us"]
                    admitted = admissions[sequence] if sequence < len(admissions) else None
                    if sequence < len(admissions):
                        if (type(admitted) is not int or admitted < max(previous, planned_us)
                                or admitted >= arms[i]["measurement_end_us"]):
                            raise ValueError("admission outside the scheduled measurement interval")
                        previous = admitted
                    db.execute("INSERT INTO expected (id,origin,sequence,planned_us,admitted_us) VALUES (?,?,?,?,?)",
                               (row["request_id"], i, sequence, planned_us, admitted))
                    sequence += 1
            if sequence != count:
                raise ValueError("incomplete ingress file")
        counts = {}
        diagnostics = {i: LeaderDiagnostics(i, settings, arms[i], traffic[str(i)]) for i in active} if measured else {}
        for replica in active:
            local_arm = arms[replica]
            receipt = verified[str(replica)]
            ledger = directory / f"observer-{replica}" / "output.jsonl"
            if digest(ledger) != receipt["output_sha256"]:
                raise ValueError("native verified output changed before reduction")
            blocks = requests = by_freeze_blocks = by_freeze_requests = 0
            last_observation = local_arm["epoch_us"]
            with ledger.open("rb") as stream:
                for line in stream:
                    row = json.loads(line)
                    if row["ordinal"] != blocks or row["run_id"] != run_id:
                        raise ValueError("non-contiguous or cross-run block output")
                    if row["observed_us"] < last_observation:
                        raise ValueError("invalid signed materialization clock")
                    last_observation = row["observed_us"]
                    within_freeze = last_observation <= local_arm["freeze_us"]
                    body = json.dumps([row["view"], row["block_id"], row["request_ids"]], separators=(",", ":")).encode()
                    block_digest = hashlib.sha256(body).hexdigest()
                    db.execute("INSERT OR IGNORE INTO canonical VALUES (?,?)", (blocks, block_digest))
                    if db.execute("SELECT digest FROM canonical WHERE ordinal=?", (blocks,)).fetchone()[0] != block_digest:
                        raise ValueError(f"observer {replica} disagrees on ordered block {blocks}")
                    blocks += 1
                    by_freeze_blocks += int(within_freeze)
                    if measured and within_freeze:
                        diagnostics[replica].block(row)
                        db.execute("INSERT INTO blocks VALUES (?,?,?,?)",
                                   (replica, row["block_id"], len(row["request_ids"]), last_observation))
                    for rid in row["request_ids"]:
                        planned = db.execute("SELECT origin,planned_us,admitted_us FROM expected WHERE id=?", (rid,)).fetchone()
                        if (planned is None or (measured and planned[2] is None)
                                or ((observer_arms is None or planned[0] == replica)
                                    and last_observation < (planned[2] if measured else planned[1]))):
                            raise ValueError("unexpected or prematurely delivered workload request")
                        if db.execute("INSERT OR IGNORE INTO seen VALUES (?,?,?,?)",
                                      (replica, rid, requests, last_observation)).rowcount:
                            requests += 1
                            by_freeze_requests += int(within_freeze)
                            if within_freeze and planned[0] == replica:
                                proposal = diagnostics[replica].request(row, planned[2]) if measured else None
                                db.execute("UPDATE expected SET done=?,proposal_us=?,commit_us=? WHERE id=?",
                                           (last_observation, proposal, row.get("commit_us"), rid))
                                db.execute("INSERT INTO local_latency VALUES (?,?,?)",
                                           (replica, last_observation - planned[1],
                                            int(last_observation < local_arm["measurement_end_us"])))
            if blocks != receipt["blocks"] or requests != receipt["unique_requests"]:
                raise ValueError("native verifier counts disagree with signed output")
            counts[str(replica)] = {
                "ordered_blocks": by_freeze_blocks, "first_seen_requests": by_freeze_requests,
                "signed_ordered_blocks": blocks, "signed_first_seen_requests": requests,
                "late_ordered_blocks": blocks - by_freeze_blocks,
                "late_first_seen_requests": requests - by_freeze_requests,
                "last_signed_observed_us": last_observation if blocks else None,
            }
        count, mean, window = db.execute(
            "SELECT count(*),avg(sample_us),coalesce(sum(in_window),0) FROM local_latency"
        ).fetchone()
        progress = (all(x["ordered_blocks"] for x in counts.values())
                    and (not settings["allocation"]["total_requests"] or count > 0))
        # Preserve the fault-recovery and legacy qualification gates. A signed,
        # healthy zero-output trial still contributes a censored cohort to a sweep.
        if not progress and not (measured and settings["case"] == "healthy"):
            raise ValueError("campaign did not demonstrate materialized progress on every correct replica")
        db.execute("CREATE INDEX latency_order ON local_latency(sample_us)")
        percentile = {}
        for pct in (50, 95, 99):
            rank = (count * pct + 99) // 100
            sample = db.execute("SELECT sample_us FROM local_latency ORDER BY sample_us LIMIT 1 OFFSET ?",
                                (max(0, rank - 1),)).fetchone()
            percentile[f"p{pct}"] = sample[0] if sample else None
        planned = settings["allocation"]["total_requests"]
        result = {"observers": counts, "planned_requests": planned,
                "progress_qualified": progress,
                "missing_at_origins_by_freeze": planned - count,
                "all_planned_materialized_at_every_observer": all(
                    row["first_seen_requests"] == planned for row in counts.values()),
                "origin_local_delivered": count, "window_origin_local_delivered": window,
                "window_goodput_tps": window * 1_000_000 / settings["allocation"]["duration_us"],
                "mean_origin_local_scheduled_to_output_us": mean, "latency_us": percentile,
                "latency_population": "scheduled to verified output, completed origin requests only",
                "deadline_us": arm["freeze_us"] if observer_arms is None else None}
        if measured:
            cohort = cohort_summary(db, sqlite_path.parent / "cohorts.sqlite", settings, arms)
            if (cohort["scheduled"], cohort["completed"], cohort["window"]["completion_count"]) != (planned, count, window):
                raise ValueError("cohort differs from verified output counts")
            for i, cutoff in cutoffs.items():
                if cutoff < arms[i]["freeze_us"] and db.execute(
                        "SELECT count(*) FROM expected WHERE origin=? AND admitted_us IS NOT NULL "
                        "AND (done IS NULL OR done>?)", (i,cutoff)).fetchone()[0]:
                    raise ValueError("early Moonshot cutoff with unfinished admissions")
            result.update(cohort=cohort, traffic=traffic, observed_cutoffs_us=cutoffs)
            result["origin_stages"] = [
                stage_report(i, stage_run_id or run_id, db.execute(
                    "SELECT admitted_us,done,proposal_us,commit_us FROM expected WHERE origin=? ORDER BY sequence",
                    (i,),
                ), role_timings[i], diagnostics[i]) for i in active
            ]
        return result


class LocalOutputChecks:
    """Use one shared-clock admission map and the earliest observation of each block.

    The native verifier compares every block and request prefix. After the
    replica summaries also agree on block fingerprints we need to check the
    requests in the longest ledger only, against the earliest time at each
    ordinal. This includes signed tails beyond the measurement cutoff.
    """
    def __init__(self):
        self.admitted = {}
        self.earliest = []

    def admit(self, key, stamp):
        if key in self.admitted:
            raise ValueError("duplicate Moonshot admission")
        self.admitted[key] = stamp

    def observe(self, ordinal, stamp):
        if ordinal == len(self.earliest):
            self.earliest.append(stamp)
        else:
            self.earliest[ordinal] = min(self.earliest[ordinal], stamp)

    def check(self, ledger, prefix):
        from replica_evidence import fingerprint
        if len(prefix) != len(self.earliest):
            raise ValueError("incomplete Moonshot measurement prefix")
        with ledger.open("rb") as stream:
            for line, stamp, expected in zip(stream, self.earliest, prefix, strict=True):
                row = json.loads(line)
                if fingerprint([row["view"], row["block_id"], row["request_ids"]]) != expected:
                    raise ValueError("Moonshot reference ledger changed after replay")
                for rid in row["request_ids"]:
                    if rid not in self.admitted or self.admitted[rid] > stamp:
                        raise ValueError("unexpected or prematurely delivered workload request")


def reduce_local_replicas(directory, run_id, settings, arm, ingress, verified):
    """Pool exact healthy origin evidence without a replica × request SQLite table."""
    from replica_evidence import finish
    checks = LocalOutputChecks()
    reports, stages, traffic = [], [], {}
    allocation = settings["allocation"]
    ids = list(range(settings["nodes"]))
    if (settings["case"] != "healthy" or settings["drain_ms"] != 5000
            or settings["active"] != ids or set(verified) != {str(i) for i in ids}
            or [entry["origin"] for entry in ingress] != ids):
        raise ValueError("Moonshot replica reduction requires a complete healthy adaptive trial")
    for i in ids:
        receipt = verified[str(i)]
        evidence = {}
        stages.append(replica_stages(directory, i, run_id, arm, receipt, settings, ingress[i]["sha256"],
                                     evidence=evidence, local_checks=checks))
        report = evidence["report"]
        if report["binding"] != receipt["final_sha256"]:
            raise ValueError("unbound Moonshot origin evidence")
        reports.append(report)
        traffic[str(i)] = evidence["traffic"]
    result = {}
    cohort = finish(result, reports, PROFILE, run_id, allocation["counts"], allocation["duration_us"],
                    settings["useful_bytes"], stages,
                    warmup_us=settings.get("warmup_us", 0))
    longest = max(reports, key=lambda r: len(r["prefix"]))
    checks.check(directory / f"observer-{longest['origin']}" / "output.jsonl", longest["prefix"])
    cohort["evidence_scope"] = "local signed committee replay and exact replica-local reduction"
    result["reduction"] = dict(cohort=cohort, traffic=traffic,
        observed_cutoffs_us={i: arm["measurement_end_us"] + reports[i]["drain_us"] for i in ids})
    return result


def run(receipt, directory, settings, *, uniform_delay_ms=None, uniform_egress_mbps=None,
        replica_summary=False):
    lanes = settings.get("dissemination") == "simpleit"
    if lanes and not replica_summary:
        raise ValueError("Moonshot Simple-IT lanes require --replica-summary")
    if replica_summary and (settings["case"] != "healthy" or settings["drain_ms"] != 5000):
        raise ValueError("Moonshot replica summaries require healthy input with 5 s adaptive drain")
    replay = None
    if uniform_delay_ms is not None or uniform_egress_mbps is not None:
        import uniform_signed_routes
        replay = uniform_signed_routes.network(settings["nodes"], uniform_delay_ms, uniform_egress_mbps)
        settings = dict(settings, network=replay)
    directory = Path(directory).resolve()
    receipt = Path(receipt).resolve(strict=True)
    artifacts, _ = verify_receipt(receipt, PROFILE)
    cli = artifacts["cli"]
    directory.mkdir(parents=True, exist_ok=False)
    run_id = secrets.token_hex(32)
    manifest = {
        "status": "preparing", "run_id": run_id, "controls": settings,
        "source_build_receipt": str(receipt), "source_build_receipt_sha256": digest(receipt),
        "artifacts": {key: digest(file) for key, file in artifacts.items()},
        "controller_sha256": digest(Path(__file__)), "processes": [], "cleanup": {},
    }
    status_file = directory / "manifest.json"
    atomic_json(status_file, manifest)
    processes = {}
    routes = None
    try:
        prefix = [str(cli), "--protocol", PROFILE]
        keys = directory / "keys"
        dealer_env = os.environ.copy()
        dealer_env.pop("MOONSHOT_SIMPLEIT_DEALER", None)
        if lanes:
            dealer_env["MOONSHOT_SIMPLEIT_DEALER"] = "1"
        public = run_json_cli([*prefix, "--keygen", str(keys), "--nodes", str(settings["nodes"])],
                              directory, "keygen-public", 90, env=dealer_env)
        members = public["public_keys"]
        if (not isinstance(members, list) or len(members) != settings["nodes"]
                or len(set(members)) != len(members) or any(len(bytes.fromhex(key)) != 32 for key in members)):
            raise ValueError("native key generation returned the wrong committee")
        for i in range(len(members)):
            secret = keys / f"node-{i}.json"
            if not secret.is_file() or secret.stat().st_mode & 0o077:
                raise ValueError(f"missing or non-private native key for validator {i}")
        if lanes:
            settings = bind_lane_keys(keys, members, settings)
            manifest["controls"] = settings
        ingress = write_ingress(directory, run_id, settings)
        manifest["ingress"] = ingress
        cfg = native_configuration(settings, directory, run_id, members, unused_addresses(len(members)), ingress)
        cfg_path = directory / "public-config.json"
        atomic_json(cfg_path, cfg)
        manifest["configuration_sha256"] = digest(cfg_path)
        active = settings["active"]
        if replay is not None:
            routes = uniform_signed_routes.SignedRoutes(
                [entry["address"] for entry in cfg["nodes"]], replay, directory,
                active, cfg_path, manifest["configuration_sha256"])
            manifest["routes_sha256"] = routes.routes_sha256
        for i in active:
            options = {"env": routes.environment(i)} if routes is not None else {}
            manifest["processes"].append(launch(cli, cfg_path, i, directory, processes, **options))
        manifest["status"] = "starting"
        atomic_json(status_file, manifest)
        observers = [Path(cfg["nodes"][i]["observer_dir"]) for i in active]
        wait_for_files([d / "ready.json" for d in observers], processes, time.monotonic() + 60)
        epoch = clock_us() + 250_000
        end = epoch + settings["allocation"]["duration_us"]
        arm = {"run_id": run_id, "epoch_us": epoch, "measurement_end_us": end,
               "freeze_us": end + settings["drain_ms"] * 1000}
        atomic_json(directory / "arm.json", arm)
        manifest["arm"] = arm
        manifest["status"] = "running"
        atomic_json(status_file, manifest)
        # Wall time for writing signed evidence after freeze. Neither of
        # these watchdogs changes the admission, protocol or output clocks.
        deadline = time.monotonic() + (arm["freeze_us"] - clock_us()) / 1_000_000 + 180
        if settings["case"] == "healthy" and settings["drain_ms"] == 5000:
            import adaptive_drain
            manifest["drain_release"] = adaptive_drain.local(observers, (arm["freeze_us"]-clock_us())/1e6)
        wait_for_files([d / "final.json" for d in observers], processes, deadline, allow_clean_exit=True)
        archive = {"schema": "commit-moonshot-archive-v1", "run_id": run_id,
                   "config_sha256": digest(cfg_path), "arm_sha256": digest(directory / "arm.json"), "observers": active}
        archive_path = directory / "public-archive-index.json"
        atomic_json(archive_path, archive)
        native = run_json_cli([*prefix, "--config", str(cfg_path), "--verify-workload-archive", str(archive_path)],
                              directory, "verified-native-archive", 900)
        if sorted(native["verified_observers"]) != active or native["run_id"] != run_id:
            raise ValueError("verified native archive does not bind the expected observer set and run")
        manifest["view_one_timeout_observers"] = check_native_proof_counts(
            directory, run_id, settings, native["observers"]
        )
        if replica_summary:
            manifest.update(reduce_local_replicas(directory, run_id, settings, arm, ingress, native["observers"]))
        else:
            manifest["reduction"] = reduce_verified_ledgers(
                directory, run_id, settings, arm, ingress, native["observers"], require_measurements=True
            )
            manifest["origin_stages"] = manifest["reduction"].pop("origin_stages")
        manifest["stage_run_id"] = run_id
        manifest["archive_sha256"] = digest(archive_path)
        manifest["verified_native_output_sha256"] = digest(directory / "verified-native-archive.stdout")
        manifest["status"] = "verified"
    except BaseException as exc:
        manifest["status"] = "failed"
        manifest["error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        failures = []
        for i, (_, group) in processes.items():
            try:
                cleanup = group.cleanup(timeout=2)
                manifest["cleanup"][str(i)] = cleanup
                if cleanup["status"] != "completed":
                    failures.append(i)
            except Exception as exc:
                failures.append(i)
                manifest["cleanup"][str(i)] = {"status": "failed", "error": str(exc)}
        proxy_error = None
        if routes is not None:
            try:
                manifest["proxy"] = routes.finish()
            except BaseException as exc:
                manifest["proxy_error"] = f"{type(exc).__name__}: {exc}"
                if manifest["status"] == "verified":
                    manifest.update(status="failed", error=manifest["proxy_error"])
                    proxy_error = exc
        if failures:
            manifest["status"] = "cleanup-failed"
        atomic_json(status_file, manifest)
        if failures:
            raise RuntimeError(f"could not confirm cleanup of validators {failures}")
        if proxy_error is not None:
            raise proxy_error
    return manifest


def finalize(directory):
    """Requalify an archived cutoff failure without starting any node or replacing evidence."""
    directory = Path(directory).resolve(strict=True)
    manifest_path = directory / "manifest.json"
    original = manifest_path.read_bytes()
    original_hash = hashlib.sha256(original).hexdigest()
    record = json.loads(original)
    if (record["status"], record.get("error")) != ("failed", "ValueError: invalid signed materialization clock"):
        raise ValueError("offline reduction requires the archived clock-cutoff failure")

    config_path = directory / "public-config.json"
    arm_path = directory / "arm.json"
    index_path = directory / "public-archive-index.json"
    config = json.loads(config_path.read_bytes())
    arm = json.loads(arm_path.read_bytes())
    run_id = record["run_id"]
    if arm != record["arm"] or arm["run_id"] != run_id or config["run_id"] != run_id:
        raise ValueError("original config and arming do not identify the failed run")
    if config["protocol"] != PROFILE or config["arm_path"] != str(arm_path):
        raise ValueError("unexpected native campaign configuration")
    if digest(config_path) != record["configuration_sha256"]:
        raise ValueError("original public configuration changed")
    settings = controls(
        len(config["nodes"]), config["total_rate"], config["duration_us"] // 1000, config["drain_us"] // 1000,
        config["useful_bytes"], config["delta_ms"], config.get("max_block_txs"), record["controls"]["case"],
        config["view_timeout_multiplier"], config["transport"], config["max_wire_bytes"],
        max_block_bytes=config.get("max_block_bytes"),
        **moonshot_budget.recorded_dissemination(config),
    )
    if (settings != record["controls"] or config["active"] != settings["active"]
            or arm["epoch_us"] + config["duration_us"] != arm["measurement_end_us"]
            or arm["measurement_end_us"] + config["drain_us"] != arm["freeze_us"]):
        raise ValueError("original controls or deadline changed")
    active = settings["active"]
    if sorted(map(int, record["cleanup"])) != active or any(
        node["status"] != "completed" or node["remaining"] for node in record["cleanup"].values()
    ):
        raise ValueError("prior node cleanup is incomplete")
    archive = json.loads(index_path.read_bytes())
    if archive != {"schema": "commit-moonshot-archive-v1", "run_id": run_id,
                   "config_sha256": digest(config_path), "arm_sha256": digest(arm_path), "observers": active}:
        raise ValueError("original archive index does not bind the active cohort, config and arm")

    receipt = Path(record["source_build_receipt"]).resolve(strict=True)
    artifacts, _ = verify_receipt(receipt, PROFILE)
    if digest(receipt) != record["source_build_receipt_sha256"] or {
        name: digest(path) for name, path in artifacts.items()
    } != record["artifacts"]:
        raise ValueError("original native receipt or executable bytes changed")

    inputs = [config_path, index_path, arm_path, directory / "qualified-output.sqlite",
              directory / "verified-native-archive.stdout", directory / "verified-native-archive.stderr"]
    for i, (node, source) in enumerate(zip(config["nodes"], record["ingress"], strict=True)):
        path = Path(source["path"]).resolve(strict=True)
        if (source["origin"] != i or source["count"] != settings["allocation"]["counts"][i]
                or node["id"] != i or node["ingress_path"] != str(path)
                or node["ingress_sha256"] != source["sha256"] or digest(path) != source["sha256"]):
            raise ValueError("original deterministic ingress differs from the campaign")
        inputs.append(path)
        if i in active:
            observer = directory / f"observer-{i}"
            if node["observer_dir"] != str(observer):
                raise ValueError("original observer path differs from the campaign")
            inputs.extend(observer / name for name in ("final.json", "evidence.json", "output.jsonl"))

    inputs_before = {path.relative_to(directory).as_posix(): digest(path) for path in inputs}
    output = Path(tempfile.mkdtemp(prefix="offline-reduction-", dir=directory))
    verified = run_json_cli(
        [str(artifacts["cli"]), "--protocol", PROFILE, "--config", str(config_path),
         "--verify-workload-archive", str(index_path)], output, "verified-native-archive", 300,
    )
    stdout = output / "verified-native-archive.stdout"
    stderr = output / "verified-native-archive.stderr"
    if (verified["verified_observers"] != active or verified["run_id"] != run_id
            or digest(stdout) != inputs_before["verified-native-archive.stdout"]
            or digest(stderr) != inputs_before["verified-native-archive.stderr"]):
        raise ValueError("offline native replay differs from the original verified transcript")
    witnesses = check_native_proof_counts(directory, run_id, settings, verified["observers"])
    database = output / "qualified-output.sqlite"
    reduction = reduce_verified_ledgers(directory, run_id, settings, arm, record["ingress"],
                                        verified["observers"], sqlite_path=database)
    if not any(row["late_ordered_blocks"] for row in reduction["observers"].values()):
        raise ValueError("archived run lacks the post-freeze output covered by this recovery")
    if inputs_before != {path.relative_to(directory).as_posix(): digest(path) for path in inputs}:
        raise ValueError("original inputs changed during offline reduction")
    if manifest_path.read_bytes() != original:
        raise ValueError("failed manifest changed during offline reduction")

    preserved = directory / "manifest.failed-before-offline-reduction.json"
    if preserved.exists():
        if preserved.read_bytes() != original:
            raise ValueError("existing archived failure belongs to another manifest")
    else:
        os.link(manifest_path, preserved)
    reducer_sha = digest(Path(__file__))
    record.pop("error")
    if "origin_stages" in reduction:
        record.update(origin_stages=reduction.pop("origin_stages"), stage_run_id=run_id)
    record.update(status="verified", reduction=reduction, archive_sha256=digest(index_path),
                  verified_native_output_sha256=digest(stdout), view_one_timeout_observers=witnesses,
                  offline_reduction={
                      "original_manifest": preserved.name, "original_manifest_sha256": original_hash,
                      "original_partial_sqlite_sha256": inputs_before["qualified-output.sqlite"],
                      "inputs_sha256": inputs_before, "reducer_sha256": reducer_sha,
                      "sqlite": str(database.relative_to(directory)), "sqlite_sha256": digest(database),
                      "verifier_stdout": str(stdout.relative_to(directory)), "verifier_stdout_sha256": digest(stdout),
                      "verifier_stderr": str(stderr.relative_to(directory)), "verifier_stderr_sha256": digest(stderr),
                  })
    atomic_json(manifest_path, record)
    return record


def main():
    if sys.argv[1:2] == ["finalize"]:
        parser = argparse.ArgumentParser(description="Offline recovery of a completed signed trial with a post-freeze tail")
        parser.add_argument("--trial", type=Path, required=True)
        finalize(parser.parse_args(sys.argv[2:]).trial)
        return
    import uniform_replay
    parser = argparse.ArgumentParser(description=__doc__)
    uniform_replay.add_arguments(parser)
    parser.add_argument("--source-build-receipt", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--nodes", required=True, type=int)
    parser.add_argument("--rate", required=True, type=int)
    parser.add_argument("--warmup-ms", type=int, default=0, help="Additional continuous offered load before measurement")
    parser.add_argument("--duration-ms", required=True, type=int)
    parser.add_argument("--drain-ms", required=True, type=int)
    parser.add_argument("--useful-bytes", required=True, type=int)
    parser.add_argument("--delta-ms", required=True, type=int)
    limits = parser.add_mutually_exclusive_group()
    limits.add_argument("--max-block-bytes", type=int,
                        help="Serialized transaction entries or Simple-IT lane tips per block, in bytes (default 1 MiB)")
    limits.add_argument("--max-block-txs", type=int, help="Legacy transaction count per block")
    parser.add_argument("--dissemination", choices=("local", "shared", "simpleit"), default="local",
                        help="Leader-local queues (default), shared forwarding, or experimental Simple-IT "
                             "threshold lanes with Moonshot ordering (local --replica-summary only)")
    parser.add_argument("--forward-interval-ms", type=int,
                        help=f"Shared dissemination only, 1–1000 ms (default {moonshot_budget.DEFAULT_FORWARD_INTERVAL_MS})")
    parser.add_argument("--lane-batch-bytes", type=int,
                        help=f"Simple-IT lane batch budget in request bytes (default {DEFAULT_LANE_BYTES})")
    parser.add_argument("--lane-delay-ms", type=int,
                        help="Simple-IT lane dwell time in ms, 0–1000 (default 0, no extra wait)")
    parser.add_argument("--lane-verification-workers", type=int,
                        help="Per-replica lane workers, 0 for inline or 1–3 (default Simple-IT CPU rule)")
    parser.add_argument("--lane-queue-capacity", type=int,
                        help="Maximum admitted requests awaiting a lane batch per origin (default 4096)")
    parser.add_argument("--view-timeout-multiplier", default=3, type=int)
    parser.add_argument("--transport-json", type=json.loads, default={})
    parser.add_argument("--max-wire-bytes", type=int, default=moonshot_budget.DEFAULT_WIRE_BYTES)
    parser.add_argument("--case", required=True, choices=CASES)
    parser.add_argument("--replica-summary", action="store_true",
                        help="Use replica-local aggregation after signed replay (healthy, 5 s adaptive drain)")
    args = parser.parse_args()
    if args.warmup_ms and (args.warmup_ms < 0 or args.duration_ms <= 0 or args.case != "healthy"
                           or args.drain_ms != 5000 or not args.replica_summary or args.warmup_ms % 1000):
        parser.error("whole-second warmup needs a healthy replica summary with 5 s drain")
    settings = controls(args.nodes, args.rate, args.duration_ms + args.warmup_ms, args.drain_ms,
                        args.useful_bytes, args.delta_ms, args.max_block_txs, args.case, args.view_timeout_multiplier,
                        args.transport_json, args.max_wire_bytes, max_block_bytes=args.max_block_bytes,
                        dissemination=args.dissemination, forward_interval_ms=args.forward_interval_ms,
                        lane_batch_bytes=args.lane_batch_bytes, lane_delay_ms=args.lane_delay_ms,
                        lane_verification_workers=args.lane_verification_workers,
                        lane_queue_capacity=args.lane_queue_capacity)
    if args.warmup_ms:
        settings["warmup_us"] = args.warmup_ms*1000
    run(args.source_build_receipt, args.output, settings,
        uniform_delay_ms=args.uniform_delay_ms, uniform_egress_mbps=args.uniform_egress_mbps,
        replica_summary=args.replica_summary)


if __name__ == "__main__":
    main()

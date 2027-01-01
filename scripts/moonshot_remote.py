"""Commit Moonshot on an existing, receipt-bound unified Linux publication.

Every validator creates its own signing key. For Simple-IT lanes, a trusted
controller dealer sends one threshold share per member via private SSH upload.
The healthy compact path verifies full archives on their originating hosts.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import gzip
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

import deployment_prepare as prep
import failure_logs
import evidence_progress as evidence_policy
import moonshot_budget
import native_capture
import evidence_dedup
import remote_native as native
import remote_worker
import runtime_evidence
import run_moonshot_local as local
import stage_summary
import unified_publication
from native_network import NativeNetwork


PROFILE = local.PROFILE
CONFIG = "public-config.json"
ARCHIVE = "public-archive-index.json"
REPLAY = "verified-native-archive"
HELPER = "controller/scripts/moonshot_remote.py"
STARTUP_SECONDS = 120
PUBLIC = "threshold-public.json"
PRIVATE_NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def plan(resolved, published, network_mode):
    from common_sustained_remote import network_settings
    if resolved["protocol"] != PROFILE:
        raise ValueError("Moonshot deployment requires the Commit Moonshot profile")
    e = resolved["effective"]
    warmup = e["duration"].get("warmup_s", 0)
    settings = local.controls(
        resolved["nodes"], e["total_honest_input_tps"], (warmup + e["duration"]["measure_s"]) * 1000,
        e["duration"]["drain_s"] * 1000, e["useful_transaction_bytes"], e["timing"]["Delta_ms"],
        case=resolved["case"], view_timeout_multiplier=e["timing"]["view_timeout_multiplier"],
        transport=e.get("transport"), max_wire_bytes=e["max_wire_bytes"],
        **moonshot_budget.native_limit(e["proposal_budget"]),
        **moonshot_budget.checked_dissemination(resolved),
    )
    if warmup:
        settings["warmup_us"] = warmup * 1_000_000
    if e.get("committee") != {k: settings[k] for k in ("nodes", "f", "quorum")}:
        raise ValueError("Moonshot quorum differs from the resolved committee")
    if (settings["allocation"] != resolved["allocation"] or settings["view_timeout_ms"] != e["timing"]["view_timeout_ms"]
            or e["faulty_identities"] != ([] if settings["case"] == "healthy" else [0])):
        raise ValueError("Moonshot origin allocation, fault or timing differs from campaign")
    hosts = unified_publication.bound_hosts(published, PROFILE)
    endpoints = []
    for host in hosts:
        native.interpreter(host)
        ip, port = host["advertised"].rsplit(":", 1)
        endpoints.append({"replica": host["replica"], "peer": [{"ip": ip, "port": int(port)}]})
    if len(hosts) != settings["nodes"] or len({row["peer"][0]["ip"] for row in endpoints}) != len(hosts):
        raise ValueError("one distinct advertised host required per Moonshot validator")
    if settings.get("dissemination") == "simpleit":
        for endpoint in endpoints:
            peer = endpoint["peer"][0]
            if (not any(ipaddress.IPv4Address(peer["ip"]) in subnet for subnet in PRIVATE_NETWORKS)
                    or not 1024 <= peer["port"] <= 65535):
                raise ValueError("Moonshot threshold lanes require private IPv4 peer endpoints")
        settings["lanes"]["remote"] = True
    network = network_settings(e, network_mode)
    settings["network"] = {"bind": "advertised", "added_one_way_ms": network["delay_ms"],
                           "egress_mbps": network["rate_mbps"], "mode": network_mode}
    selected = {k: published[k] for k in ("protocol", "build_recipe", "pin", "source_bundle_sha256")}
    selected.update(schema=1, hosts=hosts, settings=settings, nonce=uuid.uuid4().hex,
                    run_id=secrets.token_hex(32), endpoints=endpoints, network=network,
                    evidence_envelope=runtime_evidence.envelope())
    native.validate_network(selected)
    return selected


def checked_lane_dealer(binding):
    """Verify the controller-side dealer against the same checkout as the published validators."""
    if not isinstance(binding, dict) or set(binding) != {"binary", "build_receipt"}:
        raise ValueError("Moonshot threshold lanes require a controller dealer binding")
    binary, receipt = (Path(binding[key]) for key in ("binary", "build_receipt"))
    if any(not path.is_absolute() or path.is_symlink() for path in (binary, receipt)):
        raise ValueError("invalid Moonshot dealer or build receipt path")
    digest = prep.sha(receipt)
    products, record = local.verify_receipt(receipt, PROFILE)
    if (record["format"] != unified_publication.artifacts.UNIFIED_FORMAT or record["profile"] != "release"
            or "simpleit-lanes" not in record["compiled_features"].get("delugi-moonshot", ())
            or binary.resolve(strict=True) != products["cli"] or prep.sha(receipt) != digest):
        raise ValueError("expected a unified Moonshot dealer release with Simple-IT lanes")
    return products["cli"], dict(receipt_sha256=digest, binary_sha256=record["artifacts"]["moonshot-node"]["sha256"])


def distribute_lanes(binary, identity, members, settings, output, root, hosts, connections):
    """Link a fresh dealer key set to the validators' own identities. Never persist shares in output."""
    from common_sustained_remote import all_ok
    if (len(members) != settings["nodes"] or len(set(members)) != len(members)
            or any(not re.fullmatch("[0-9a-f]{64}", key) for key in members)
            or [h["replica"] for h in hosts] != list(range(len(members)))):
        raise ValueError("invalid Moonshot threshold membership")
    with tempfile.TemporaryDirectory(prefix="moonshot-dealer-") as temporary:
        committee = Path(temporary) / "members.json"
        keys = Path(temporary) / "keys"
        prep.json_file(committee, members)
        if prep.sha(binary) != identity["binary_sha256"]:
            raise ValueError("Moonshot dealer changed")
        dealer = subprocess.run([str(binary), "--lane-dealer", str(keys), "--members", str(committee)],
                                cwd=temporary, check=True, capture_output=True, timeout=90)
        shares = [f"threshold-{member}.json" for member in members]
        if (json.loads(dealer.stdout) != {"public_keys": members} or keys.is_symlink()
                or {p.name for p in keys.iterdir()} != {PUBLIC, *shares}):
            raise ValueError("unexpected Moonshot threshold dealer output")
        bound = local.bind_lane_keys(keys, members, settings)
        public = keys / PUBLIC
        if set(json.loads(public.read_bytes())) != {"schema", "members", "availability", "quorum", "fast"}:
            raise ValueError("unexpected Moonshot threshold public file")
        destination = output / "keys"
        destination.mkdir(mode=0o700)
        shutil.copyfile(public, destination / PUBLIC)
        if prep.sha(destination / PUBLIC) != bound["lanes"]["public_sha256"]:
            raise ValueError("Moonshot threshold public file changed")

        def provision(host):
            i = host["replica"]
            connections[i].upload(public, str(root / "keys" / PUBLIC))
            connections[i].upload(keys / shares[i], str(root / "keys" / shares[i]))

        all_ok(hosts, provision, "Moonshot threshold share installation")
    return bound


def public_member(root, request):
    """Use the native committee generator privately, retaining only this host's member."""
    i = request["host"]["replica"]
    settings = request["settings"]
    keys = root / "keys"
    keys.mkdir(mode=0o700)
    (root / "ingress").mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=keys) as temporary:
        command = [request["host"]["binary"]["path"], "--protocol", PROFILE, "--keygen", temporary,
                   "--nodes", str(settings["nodes"])]
        env = os.environ.copy()
        env.pop("MOONSHOT_SIMPLEIT_DEALER", None)
        result = subprocess.run(command, cwd=root, capture_output=True, timeout=90, check=True, env=env)
        public = json.loads(result.stdout)["public_keys"][i]
        candidate = Path(temporary) / f"node-{i}.json"
        if (len(bytes.fromhex(public)) != 32 or candidate.is_symlink() or not candidate.is_file()
                or candidate.stat().st_mode & 0o077):
            raise ValueError("native key generation did not produce a private member")
        if i in settings["active"]:
            candidate.rename(keys / candidate.name)
    return public


def evidence_names(i):
    return [CONFIG, ARCHIVE, "arm.json", "process.json", REPLAY + ".stdout", REPLAY + ".stderr",
            *[f"observer-{i}/{name}" for name in ("ready.json", "final.json", "output.jsonl", "evidence.json")]]


def ownership(request):
    return {"nonce": request["nonce"], "replica": request["host"]["replica"],
            "plan_sha256": request["plan_sha256"], "run_id": request["run_id"]}


def archive_index(request, arm_sha256):
    return {"schema": "commit-moonshot-archive-v1", "run_id": request["run_id"],
            "config_sha256": request["config_sha256"], "arm_sha256": arm_sha256,
            "observers": [request["host"]["replica"]]}


def rpc(request):
    """Fixed host operations in one nonce-bound directory. No command or key payloads."""
    root = native.checked_root(request)
    if request["protocol"] != PROFILE:
        raise ValueError("wrong Moonshot protocol")
    action = request["action"]
    i = request["host"]["replica"]
    if action == "prepare":
        identity = native.check_artifacts(request)
        member = public_member(root, request)
        ingress = local.write_origin_ingress(root, request["run_id"], request["settings"], i)
        return {"identity": identity, "public_key": member,
                "ingress": {k: ingress[k] for k in ("origin", "count", "sha256")}}
    if action == "cleanup":
        # Key removal is independent of the process state, even after failed startup.
        keys = root / "keys"
        if keys.exists():
            shutil.rmtree(keys)
        return native.rpc(request) | {"key_removed": True}
    if i not in request["settings"]["active"]:
        raise ValueError("the withheld leader cannot be armed or collected")
    if prep.sha(root / CONFIG) != request["config_sha256"]:
        raise ValueError("remote Moonshot configuration changed")
    if action in ("ready", "arm"):
        ready_path = root / f"observer-{i}" / "ready.json"
        if not ready_path.exists():
            if action == "arm":
                raise ValueError("Moonshot arm requested before readiness")
            return None
        ready = native.bounded_json(ready_path, 65536)
        process = remote_worker.owned_state(root / "process.json", request["nonce"])
        if (ready["run_id"] != request["run_id"] or ready["protocol"] != PROFILE
                or ready["id"] != i or not ready["active"] or ready["pid"] != process["pid"]
                or process["binary_sha256"] != request["host"]["binary"]["sha256"]):
            raise ValueError("wrong Moonshot startup identity")
        if action == "ready":
            return ready
        if ready != request["ready"]:
            raise ValueError("Moonshot readiness changed before arm")
        epoch = local.clock_us() + 500_000
        end = epoch + request["settings"]["allocation"]["duration_us"]
        arm = {"run_id": request["run_id"], "epoch_us": epoch, "measurement_end_us": end,
               "freeze_us": end + request["settings"]["drain_ms"] * 1000}
        native.publish_startup(root, "arm.json", arm)
        return {"arm": arm, "sha256": prep.sha(root / "arm.json")}
    if action == "verify":
        lanes = request["settings"].get("dissemination") == "simpleit"
        if lanes and not request.get("local_summary"):
            raise ValueError("Moonshot threshold lanes require replica-local replay and aggregation")
        native.check_artifacts(request)
        state = native.rpc(request | {"action": "cleanup"})
        if state != {"state": "finished", "exit_code": 0}:
            raise ValueError("Moonshot process did not finish cleanly")
        return verify_frozen(root, request, request["host"]["binary"]["path"])
    raise ValueError("unexpected Moonshot control action")


def verify_frozen(root, request, binary):
    i = request["host"]["replica"]
    lanes = request["settings"].get("dissemination") == "simpleit"
    index = archive_index(request, prep.sha(root / "arm.json"))
    native.publish_startup(root, ARCHIVE, index)
    verified = local.run_json_cli([str(binary), "--protocol", PROFILE, "--config", CONFIG,
                                   "--verify-workload-archive", ARCHIVE], root, REPLAY, evidence_policy.replay_seconds(request["settings"]))
    if (verified["run_id"] != request["run_id"] or verified["verified_observers"] != [i]
            or set(verified["observers"]) != {str(i)}):
        raise ValueError("unexpected Moonshot replica replay identity")
    arm = json.loads((root / "arm.json").read_bytes())
    member = json.loads((root / CONFIG).read_bytes())["nodes"][i]
    evidence = {} if request.get("local_summary") else None
    report = local.replica_stages(root, i, request["nonce"], arm, verified["observers"][str(i)],
                                  request["settings"], member["ingress_sha256"], evidence=evidence)
    if evidence is not None:
        ready = request["expected_ready"]
        startup = request["expected_arm"]
        process = json.loads((root/"process.json").read_bytes())
        summary = verified["observers"][str(i)]
        if (index != archive_index(request, startup["sha256"]) or startup["arm"] != arm
                or prep.sha(root/CONFIG) != request["config_sha256"]
                or json.loads((root/f"observer-{i}/ready.json").read_bytes()) != ready
                or process["pid"] != ready["pid"] or process["nonce"] != request["nonce"]
                or process["binary_sha256"] != request["host"]["binary"]["sha256"]
                or summary.get("verified_proof_summaries") is not True
                or prep.sha(root/f"observer-{i}/evidence.json") != summary["evidence_sha256"]):
            raise ValueError("Moonshot local replay identity or cleanup mismatch")
        if lanes:
            lane_hash = prep.sha(root/f"observer-{i}/lanes.bin")
            if (lane_hash != evidence["traffic"]["lane_metrics"]["evidence_sha256"]
                    or prep.sha(root/"keys"/PUBLIC) != request["settings"]["lanes"]["public_sha256"]):
                raise ValueError("Moonshot lane proof archive or dealer public file changed after replay")
            evidence["lane_archive_sha256"] = lane_hash
        return dict(evidence, origin_stages=report, receipt=summary, index=index)
    return {"index": index, "replay_sha256": prep.sha(root / (REPLAY + ".stdout")), "origin_stages": report}


def export(request, stream):
    root = native.checked_root(request)
    i = request["host"]["replica"]
    if request.get("defer_verification"):
        if request["protocol"] != PROFILE or i not in request["settings"]["active"]:
            raise ValueError("unexpected Moonshot capture observer")
        native.check_artifacts(request)
        names = [CONFIG, "arm.json", "process.json",
                 *[f"observer-{i}/{n}" for n in ("ready.json", "final.json", "output.jsonl", "evidence.json")]]
        if request["settings"].get("dissemination") == "simpleit":
            names.extend([f"observer-{i}/lanes.bin", "keys/" + PUBLIC])
        if not evidence_dedup.send(request, root, names, stream, ownership(request), PROFILE, i):
            native_capture.send(root, names, stream, ownership(request))
        return
    if (request["protocol"] != PROFILE or i not in request["settings"]["active"]
            or request["settings"].get("dissemination") == "simpleit"):
        raise ValueError("unexpected Moonshot observer")
    if "payload_dedup" in request:
        import evidence_dedup as dedup
        names = evidence_names(i)
        if dedup.send(request, root, names, stream, ownership(request), PROFILE, i, max_files=len(names)):
            return
        raise ValueError("invalid Moonshot payload transfer request")
    with gzip.GzipFile(fileobj=stream, mode="wb", compresslevel=1) as out:
        runtime_evidence.pack(root, evidence_names(i), out, ownership(request))


def _live_exports(output, active, connections, root, requests, timeout, result):
    from contextlib import nullcontext
    from common_sustained_remote import all_ok
    import evidence_dedup as dedup
    jobs = {}
    for host in active:
        i = host["replica"]
        jobs[i] = (connections[i], [native.interpreter(host), str(root / HELPER), "_export"], requests[i], timeout)
    shared = dedup.enabled([connections[i] for i in jobs])
    transfers = dedup.collect(output, PROFILE, jobs) if shared else None
    with (dedup.replay(output, transfers) if shared else nullcontext()) as archive:
        def collect(host):
            i = host["replica"]
            directory = output / f"host-{i}"
            directory.mkdir(mode=0o700)
            meta = ownership(requests[i])
            limit = len(evidence_names(i))
            if shared:
                record = archive.extract(i, directory, meta, max_files=limit)
            else:
                stream_path = output / f"evidence-{i}.stream.gz"
                with stream_path.open("xb") as stream:
                    connections[i].command(jobs[i][1], input=json.dumps(requests[i]).encode(),
                                           stdout=stream, stderr=subprocess.PIPE, timeout=timeout)
                with gzip.open(stream_path, "rb") as stream:
                    record = runtime_evidence.unpack(stream, directory, expected_metadata=meta, max_files=limit)
                record["archive_bytes"] = stream_path.stat().st_size
            summary = check_collection(directory, requests[i], result["ready"][i],
                                       result["arms"][i], result["authentication"][i])
            # Preserve both the per-host archive and the reducer's conventional observer paths.
            destination = output / f"observer-{i}"
            destination.mkdir(mode=0o700)
            for path in (directory / destination.name).iterdir():
                os.link(path, destination / path.name)
            return {"stream": record, "observer": summary}
        return all_ok(active, collect, "Moonshot collection")


def check_collection(directory, request, ready, arm, replay):
    i = request["host"]["replica"]
    if {str(path.relative_to(directory)) for path in directory.rglob("*") if path.is_file()} != set(evidence_names(i)):
        raise ValueError("unexpected Moonshot evidence inventory")
    index = archive_index(request, arm["sha256"])
    if (replay["index"] != index or json.loads((directory / ARCHIVE).read_bytes()) != index
            or prep.sha(directory / CONFIG) != request["config_sha256"]
            or prep.sha(directory / "arm.json") != arm["sha256"]
            or json.loads((directory / "arm.json").read_bytes()) != arm["arm"]
            or json.loads((directory / f"observer-{i}/ready.json").read_bytes()) != ready
            or prep.sha(directory / (REPLAY + ".stdout")) != replay["replay_sha256"]):
        raise ValueError("Moonshot configuration, startup or native verification changed during collection")
    process = json.loads((directory / "process.json").read_bytes())
    if (process["nonce"] != request["nonce"] or process["pid"] != ready["pid"]
            or process["binary_sha256"] != request["host"]["binary"]["sha256"]
            or process.get("exit_code") != 0 or not process["owned_group_cleanup"]["group_empty"]):
        raise ValueError("unconfirmed Moonshot process or cleanup")
    verified = json.loads((directory / (REPLAY + ".stdout")).read_bytes())
    if (verified["run_id"] != request["run_id"] or verified["verified_observers"] != [i]
            or set(verified["observers"]) != {str(i)}):
        raise ValueError("unexpected Moonshot replay observer")
    summary = verified["observers"][str(i)]
    for name, field in (("final.json", "final_sha256"), ("output.jsonl", "output_sha256"),
                        ("evidence.json", "evidence_sha256")):
        if prep.sha(directory / f"observer-{i}" / name) != summary[field]:
            raise ValueError("signed Moonshot observer files changed during collection")
    return summary


# The runtime uses the same bounded source archive and exclusive SSH writes as
# remote_native. The validator's private directory is never uploaded or exported.
_CREATE = """import json,sys
from pathlib import Path
p=Path(sys.argv[1])
p.mkdir(mode=0o700)
(p/'owner.json').write_text(json.dumps({'nonce':sys.argv[2],'plan_sha256':sys.argv[3]}))
"""


def install(connection, root, request, upload, runtime_sha):
    python = native.interpreter(request["host"])
    connection.command([python, "-c", _CREATE, str(root), request["nonce"], request["plan_sha256"]],
                       capture_output=True, timeout=30)
    native.install_runtime(connection, python, root, upload, runtime_sha, timeout=90)


def check_distribution_summary(settings, stages, traffic, *, warmup_admitted=0, signer=None, replay=None):
    """Reconcile signed dissemination and inclusion evidence before pooling the cohort."""
    lanes = settings.get("dissemination") == "simpleit"
    if not lanes and ("simpleit_dissemination" in stages or "lane_metrics" in traffic
                      or "lane_progress_at_cutoff" in traffic):
        raise ValueError("unexpected Moonshot lane evidence")
    if settings.get("dissemination") != "shared":
        if "shared_dissemination" in stages or "forwarding" in traffic:
            raise ValueError("unexpected Moonshot dissemination evidence")
        if not lanes:
            return
    # Both dissemination modes run over the whole signed load, including the warmup prefix.
    admitted = stages["admitted"] + warmup_admitted
    detail = stages.get("simpleit_dissemination" if lanes else "shared_dissemination")
    fields = ("own_proposer", "other_proposer", "other_proposer_validated")
    if (not isinstance(detail, dict)
            or any(type(detail.get(k)) is not int or detail[k] < 0 for k in fields)
            or detail["own_proposer"] + detail["other_proposer"] != stages["completed"]
            or detail["other_proposer_validated"] > detail["other_proposer"]
            or stages["covered"] != stages.get("leader_path", {}).get("covered", 0)
                                    + detail["other_proposer_validated"]):
        raise ValueError("inconsistent Moonshot dissemination evidence")
    if lanes:
        metrics = traffic.get("lane_metrics")
        local.check_lane_metrics(metrics, signer, settings["lanes"])
        progress = traffic.get("lane_progress_at_cutoff")
        counts = ("batched", "locally_certified", "unbatched", "batched_after_cutoff")
        receipt = (replay or {}).get("receipt", {})
        if ("forwarding" in detail or not isinstance(progress, dict)
                or any(type(progress.get(k)) is not int or progress[k] < 0 for k in counts)
                or progress["locally_certified"] > progress["batched"]
                or progress["batched"] + progress["unbatched"] != admitted
                or progress["batched_after_cutoff"] > progress["unbatched"]
                or receipt.get("admitted") != admitted or receipt.get("blocks") != metrics["cuts"]
                or receipt.get("unique_requests") != metrics["expanded"]
                or not re.fullmatch("[0-9a-f]{64}", metrics.get("evidence_sha256", ""))
                or replay.get("lane_archive_sha256") != metrics["evidence_sha256"]):
            raise ValueError("inconsistent Moonshot lane replay or admission evidence")
        return
    stats = traffic.get("forwarding")
    local.check_forwarding(stats, admitted, settings["workload_payload_bytes"])
    if (detail.get("forwarding") != stats
            or stats.get("unsent_at_freeze") != admitted - stats["sent_requests"]
            or stats.get("scheduled_payload_bytes") != stats["sent_requests"]
                * settings["workload_payload_bytes"] * (settings["nodes"] - 1)):
        raise ValueError("inconsistent Moonshot dissemination evidence")


def run(resolved, published, output, *, network_mode="controlled", connection_factory=None, persist_result=True,
        defer_verification=False):
    from common_sustained_remote import all_ok, every
    if connection_factory is None:
        from aliyun_bench import campaign_connections
        with campaign_connections(prep.Connection) as factory:
            return run(resolved, published, output, network_mode=network_mode, connection_factory=factory,
                       persist_result=persist_result, defer_verification=defer_verification)
    selected = plan(resolved, published, network_mode)
    if defer_verification:
        if (network_mode != "observed-wan-v1" or selected["settings"]["case"] != "healthy"
                or selected["settings"]["drain_ms"] != 5000):
            raise ValueError("Moonshot deferred capture requires healthy adaptive drain on the WAN")
        selected["defer_verification"] = True
    hosts, settings, run_id = selected["hosts"], selected["settings"], selected["run_id"]
    lanes = settings.get("dissemination") == "simpleit"
    if lanes:
        dealer, selected["lane_dealer"] = checked_lane_dealer(published.get("lane_dealer"))
    active = [h for h in hosts if h["replica"] in settings["active"]]
    output = Path(output).resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    runtime = output / "runtime.tar"
    selected["runtime"] = native.archive_selected(prep.ROOT, native.RUNTIME_FILES, runtime, "native-runtime")
    prep.json_file(output / "plan.json", selected)
    plan_hash = prep.sha(output / "plan.json")
    root = native.root_for(selected["nonce"])
    connections = {h["replica"]: connection_factory(h) for h in hosts}
    requests = {}
    for h in hosts:
        requests[h["replica"]] = {k: selected[k] for k in
            ("protocol", "run_id", "nonce", "settings", "pin", "source_bundle_sha256", "build_recipe")}
        requests[h["replica"]].update(plan_sha256=plan_hash, host={k: h[k] for k in
            ("replica", "binary", "native_binaries", "python_executable")})
    result = {"schema": 1, "status": "failed", "protocol": PROFILE, "nonce": selected["nonce"],
              "run_id": run_id, "controls": settings, "correct_replicas": settings["active"],
              "comparison_eligible": False, "plan_sha256": plan_hash}
    policy = evidence_policy.limits(evidence_policy.population(settings))
    result["evidence_limits"] = policy
    network = None
    stderr = {}
    exited_before_abort = None

    def control(host, action, **extras):
        i = host["replica"]
        reply = connections[i].command(
            [native.interpreter(host), str(root / HELPER), "_rpc"],
            input=json.dumps(requests[i] | {"action": action} | extras), text=True, capture_output=True,
            timeout=policy["rpc_s"] + policy["finalize_s"] if action == "verify" else 120 if action == "prepare" else 20)
        return json.loads(reply.stdout)

    def prepare(host):
        i = host["replica"]
        installer = native.fleet_runtime if defer_verification else install
        installer(connections[i], root, requests[i], upload, selected["runtime"]["sha256"])
        return control(host, "prepare")

    try:
        # Compute the independent controller commitments during host setup.
        # Only the compact schedule and fresh run ID travel over SSH.
        with ThreadPoolExecutor(max_workers=1) as pool:
            expected = pool.submit(local.write_ingress, output, run_id, settings)
            with native.runtime_upload(runtime) as upload:
                result["prepared"] = all_ok(hosts, prepare, "private Moonshot preparation")
            ingress = expected.result()
        result["ingress"] = ingress
        for i, row in enumerate(ingress):
            if result["prepared"][i]["ingress"] != {k: row[k] for k in ("origin", "count", "sha256")}:
                raise ValueError(f"Moonshot origin {i} generated a different schedule")
        members = [result["prepared"][i]["public_key"] for i in range(len(hosts))]
        if len(set(members)) != len(hosts) or any(len(bytes.fromhex(x)) != 32 for x in members):
            raise ValueError("invalid or duplicate Moonshot public keys")
        if lanes:
            settings = distribute_lanes(dealer, selected["lane_dealer"], members, settings, output,
                                        root, hosts, connections)
            result["controls"] = settings
            for request in requests.values():
                request["settings"] = settings
        config = local.native_configuration(settings, output, run_id, members,
            [h["advertised"] for h in hosts], ingress, relative_paths=True)
        prep.json_file(output / CONFIG, config)
        result["configuration_sha256"] = prep.sha(output / CONFIG)
        limit = STARTUP_SECONDS + (config["duration_us"] + config["drain_us"]) // 1_000_000 + max(300, policy["finalize_s"])

        def deploy(host):
            i = host["replica"]
            requests[i]["config_sha256"] = result["configuration_sha256"]
            supervisor = {"action": "run", "nonce": selected["nonce"], "directory": str(root),
                          "binary": host["binary"]["path"], "binary_sha256": host["binary"]["sha256"],
                          "state": str(root / "process.json"), "budget": host["budget"], "max_runtime_seconds": limit,
                          "arguments": ["--protocol", PROFILE, "--config", CONFIG, "--id", str(i)]}
            supervisor_path = output / f"supervisor-{i}.json"
            prep.json_file(supervisor_path, supervisor)
            connections[i].upload(output / CONFIG, str(root / CONFIG))
            connections[i].upload(supervisor_path, str(root / "supervisor.json"))

        all_ok(active, deploy, "Moonshot validator deployment")
        network = NativeNetwork(selected, root, connections)
        result["network"] = network.configure_network()

        def launch(host):
            i = host["replica"]
            path = output / f"supervisor-{i}.log"
            with path.open("xb") as log, tempfile.TemporaryFile(dir=output) as err:
                try:
                    connections[i].command(
                        [native.interpreter(host), str(root / "controller/scripts/remote_worker.py"),
                         "--request", str(root / "supervisor.json")], stdout=log, stderr=err,
                        timeout=limit + 30)
                finally:
                    stderr[i] = failure_logs.stream_tail(err)
            summary = json.loads(path.read_bytes().splitlines()[-1])
            if (summary["event"] != "deployment_resource_summary" or summary["nonce"] != selected["nonce"]
                    or summary["budget"] != host["budget"] or summary["exit_code"] != 0
                    or summary["timed_out"] or not summary["owned_group_cleanup"]["group_empty"]):
                raise RuntimeError("Moonshot resource supervisor failed")
            return summary

        with ThreadPoolExecutor(max_workers=len(active)) as pool:
            futures = {h["replica"]: pool.submit(launch, h) for h in active}
            deadline = time.monotonic() + STARTUP_SECONDS

            def ready(host):
                while time.monotonic() < deadline:
                    if any(future.done() for future in futures.values()):
                        raise RuntimeError("Moonshot validator exited before arm")
                    response = control(host, "ready")
                    if response:
                        return response
                    time.sleep(0.15)
                raise TimeoutError("Moonshot committee readiness exceeded startup bound")

            def arm(host):
                started = time.monotonic_ns()
                answer = control(host, "arm", ready=result["ready"][host["replica"]])
                return answer | {"controller_started_ns": started, "controller_finished_ns": time.monotonic_ns()}

            try:
                result["ready"] = all_ok(active, ready, "Moonshot readiness")
                result["arms"] = all_ok(active, arm, "Moonshot arming")
                import adaptive_drain
                if adaptive_drain.enabled(PROFILE, settings["case"], settings["drain_ms"]/1000):
                    result["adaptive_drain"] = adaptive_drain.remote(connections,
                        {i: root/f"observer-{i}" for i in settings["active"]}, config["duration_us"]/1e6+10)
                result["resources"] = all_ok(active, lambda h: futures[h["replica"]].result(), "Moonshot completion")
                if any("affinity" in h["budget"] for h in hosts):
                    result["cpu_resources"] = dict(result["resources"])
            except BaseException:
                # An earlier startup or control error can require stopping
                # perfectly healthy validators. Don't count those as crashes.
                stopped, _ = every(active, lambda h: control(h, "cleanup"))
                exited_before_abort = {i for i, row in stopped.items()
                                       if isinstance(row, dict) and row.get("state") == "finished"}
                raise

        if defer_verification:
            if "adaptive_drain" not in result:
                raise ValueError("deferred Moonshot replay requires complete drain evidence")
            jobs = {h["replica"]: (connections[h["replica"]], [native.interpreter(h), str(root / HELPER), "_export"],
                                    dict(requests[h["replica"]], defer_verification=True),
                                    max(900, policy["rpc_s"])) for h in active}
            result["transfers"] = native_capture.download_group(output, PROFILE, jobs)
            result["status"] = "captured"
            return result
        if "adaptive_drain" in result:
            def verify_summary(host):
                i = host["replica"]
                return control(host, "verify", local_summary=True,
                               expected_ready=result["ready"][i], expected_arm=result["arms"][i])
            auth = all_ok(active, verify_summary, "Moonshot replica replay")
            return finish_summary(result, requests, auth, config, selected, members)
        if lanes:
            raise ValueError("Moonshot threshold lanes require healthy adaptive drain")
        result["authentication"] = all_ok(active, lambda h: control(h, "verify"), "signed Moonshot replay")

        result["collection"] = _live_exports(output, active, connections, root, requests,
                                              max(900, policy["rpc_s"]), result)
        verified = {str(i): row["observer"] for i, row in result["collection"].items()}
        arms = {i: row["arm"] for i, row in result["arms"].items()}
        result["view_one_timeout_observers"] = local.check_native_proof_counts(output, run_id, settings, verified)
        result["reduction"] = local.reduce_verified_ledgers(
            output, run_id, settings, None, ingress, verified, observer_arms=arms, require_measurements=True,
            stage_run_id=selected["nonce"])
        reports = [result["authentication"][i].pop("origin_stages") for i in settings["active"]]
        if result["reduction"].pop("origin_stages") != reports:
            raise ValueError("Moonshot replica latency summaries disagree with independently replayed outputs")
        stage_summary.merge(reports, PROFILE, selected["nonce"], settings["active"],
                            expected=result["reduction"]["cohort"])
        result.update(origin_stages=reports, stage_run_id=selected["nonce"])
        result["agreement"] = {"verified_observers": sorted(arms), "boundary": "all signed block and request prefixes"}
        result["status"] = "completed"
    except Exception as error:
        result.update(status="failed", error=f"{type(error).__name__}: {error}")
    finally:
        clean, errors = every(hosts, lambda h: control(h, "cleanup"))
        result["cleanup"] = clean
        for h in hosts:
            i = h["replica"]
            code = clean[i].get("exit_code") if isinstance(clean.get(i), dict) else None
            if h in active:
                confirmed = (type(code) is int and clean[i] ==
                             {"state": "finished", "exit_code": code, "key_removed": True})
                if confirmed and code != 0:
                    result["status"] = "failed"
                    # remote_worker reserves 124/125 for supervisor timeout
                    # and descendants left behind after a zero native exit.
                    result.setdefault("supervisor_failures", {})[i] = code
                    if code not in (124, 125) and (exited_before_abort is None or i in exited_before_abort):
                        result.setdefault("process_failures", {})[i] = code
            else:
                confirmed = clean.get(i) == {"state": "not_started", "key_removed": True}
            if not confirmed:
                errors.setdefault(i, "Moonshot termination or key removal unconfirmed")
        if errors:
            result.update(status="failed", cleanup_errors=errors)
        if network is not None:
            try:
                network.clear_network()
            except Exception as error:
                result.update(status="failed", network_cleanup_error=str(error))
            result["network"] = network.network_evidence
        if result["status"] == "failed" and network is not None:
            targets = set(result.get("supervisor_failures", {})) | set(errors)
            failure_logs.collect(output, result, targets or set(settings["active"]),
                                 local=("node.stderr", stderr.get))
        if (not errors and set(clean) == set(range(len(hosts)))
                and all(row.get("state") == "finished" and type(row.get("exit_code")) is int
                        and row.get("key_removed") is True for row in clean.values())):
            if "arms" in result:
                phase = ("postprocess" if result["status"] in ("completed", "captured") else
                         "verification" if "resources" in result else "workload")
                failure_logs.confirm_cleanup(result, clean, result.get("network"), protocol=PROFILE, phase=phase)
            elif result.get("process_failures"):
                failure_logs.confirm_cleanup(result, clean, result.get("network"))
        if persist_result:
            import trial_storage
            trial_storage.write_result(output / "result.json", result)
    return result


def finish_summary(result, requests, auth, config, selected, members):
    import replica_evidence
    settings = result["controls"]
    result["authentication"] = auth
    ids = settings["active"]
    reports = [auth[i].pop("report") for i in ids]
    stages = [auth[i].pop("origin_stages") for i in ids]
    for i in ids:
        if (reports[i]["binding"] != auth[i]["receipt"]["final_sha256"]
                or auth[i]["index"] != archive_index(requests[i], result["arms"][i]["sha256"])):
            raise ValueError("Moonshot report differs from signed replay")
        check_distribution_summary(settings, stages[i], auth[i]["traffic"],
                                   warmup_admitted=reports[i].get("warmup", {}).get("admitted", 0),
                                   signer=members[i], replay=auth[i])
    cohort = replica_evidence.finish(result, reports, PROFILE, selected["nonce"],
        settings["allocation"]["counts"], config["duration_us"], settings["useful_bytes"], stages,
        warmup_us=settings.get("warmup_us", 0))
    result["reduction"] = dict(cohort=cohort, traffic={str(i):auth[i]["traffic"] for i in ids})
    result["agreement"] = cohort["agreement"]
    result["status"] = "completed"
    return result


def verify_captured(output, result, binding):
    """Replay all origin logs using the authority keys and schedules selected at arm."""
    output = Path(output).resolve(strict=True)
    selected = native_capture.load_plan(output, result, ("prepared", "ready", "arms", "resources"))
    settings, hosts = result["controls"], selected["hosts"]
    ids = list(range(len(hosts)))
    if (selected["protocol"] != PROFILE or selected["run_id"] != result["run_id"]
            or settings["active"] != ids or "adaptive_drain" not in result
            or not failure_logs.confirmed(result, PROFILE, len(ids))):
        raise ValueError("invalid Moonshot replay identity or process isolation")
    unified_publication.validate_binding(selected, PROFILE)
    binary = native_capture.verifier(PROFILE, binding, selected["pin"])["cli"]
    expected = selected["settings"]
    if expected.get("dissemination") == "simpleit":
        expected = dict(expected, lanes=dict(expected["lanes"], public_sha256=prep.sha(output/"keys"/PUBLIC)))
        if prep.sha(binary) != selected["lane_dealer"]["binary_sha256"]:
            raise ValueError("Moonshot verifier differs from the trusted lane dealer")
    members = [result["prepared"][i]["public_key"] for i in ids]
    config = local.native_configuration(settings, output, selected["run_id"], members,
        [h["advertised"] for h in hosts], result["ingress"], relative_paths=True)
    if (expected != settings or prep.sha(output/CONFIG) != result["configuration_sha256"]
            or json.loads((output/CONFIG).read_bytes()) != config):
        raise ValueError("Moonshot verification configuration differs from armed plan")
    requests = {i: dict(nonce=selected["nonce"], run_id=selected["run_id"], settings=settings,
                        host=hosts[i], plan_sha256=result["plan_sha256"], config_sha256=result["configuration_sha256"],
                        local_summary=True, expected_ready=result["ready"][i], expected_arm=result["arms"][i])
                for i in ids}

    def replay(i):
        request = requests[i]
        with native_capture.extracted(output, i, result["transfers"][i], ownership(request), shared) as (root, _):
            process = native.bounded_json(root/"process.json")
            if (process["exit_code"] != 0 or process["owned_group_cleanup"]["group_empty"] is not True
                    or process.get("timed_out") or process["pid"] != result["resources"][i]["pid"]
                    or result["cleanup"][i] != {"state": "finished", "exit_code": 0, "key_removed": True}
                    or prep.sha(root/CONFIG) != result["configuration_sha256"]):
                raise ValueError("invalid Moonshot supervisor or configuration binding")
            (root / "ingress").mkdir(mode=0o700)
            os.link(output / "ingress" / f"{i}.jsonl", root / "ingress" / f"{i}.jsonl")
            return i, verify_frozen(root, request, binary)

    with evidence_dedup.replay(output, result["transfers"]) as shared:
        auth = dict(native.host_stage(ids, replay, min(2, len(ids))))
    return finish_summary(result, requests, auth, config, selected, members)


if __name__ == "__main__":
    if sys.argv[1:] == ["_rpc"]:
        print(json.dumps(rpc(json.load(sys.stdin))))
    elif sys.argv[1:] == ["_export"]:
        export(json.load(sys.stdin), sys.stdout.buffer)
    else:
        raise SystemExit("Use campaign_execute for an explicitly selected Commit Moonshot deployment")

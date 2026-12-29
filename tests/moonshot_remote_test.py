"""Offline Moonshot controller checks with no SSH, cloud API or network listeners."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import campaign_adapters
import campaign_traffic
import moonshot_remote as remote
from moonshot_remote import local, native, prep
import role_summary
import stage_summary


def campaign(case="healthy", n=4, *, useful=4, options=None):
    config = json.loads((ROOT / "benchmark/configs/compact-campaign.example.json").read_bytes())
    config.update(protocols=[local.PROFILE], committees=[n], useful_transaction_bytes=useful,
                  batching={"useful_bytes_target":None, "max_wait_ms":None},
                  proposal_budget={"useful_bytes":None, "max_payload_refs":None},
                  protocol_options={local.PROFILE: options if options is not None else
                                    {"max_block_txs": 24, "view_timeout_multiplier": 4}},
                  duration={"warmup_s": 0, "measure_s": 1, "drain_s": 1}, total_honest_input_tps=[8],
                  fault_cases=["silent-first-leader"])
    return campaign_adapters.resolve(config, local.PROFILE, n, 8, case)


def hosts(n=4):
    binary = {"path": "/owned/moonshot-node", "sha256": "a" * 64}
    return [{"replica": i, "advertised": f"10.0.0.{1+i}:8500", "binary": binary,
             "native_binaries": {"node": binary}, "budget": {"cpus": [0]}, "network_interface": "eth0",
             "python_executable": "/usr/bin/python3"} for i in range(n)]


PUBLICATION = {"protocol": local.PROFILE, "build_recipe": {}, "pin": {}, "source_bundle_sha256": "b" * 64}


def write(path, value):
    # Mirror the native writer. Readiness can be polled while this thread runs.
    temporary = path.with_name(path.name + ".tmp")
    prep.json_file(temporary, value)
    temporary.replace(path)
    return prep.sha(path)


def traffic(arm):
    rows = {}
    for name, at, size in (("before", arm["epoch_us"], 10), ("after", arm["measurement_end_us"], 110),
                           ("after_shutdown", arm["freeze_us"], 210)):
        rows[name] = {"target_us": at, "sample_start_us": at, "sample_end_us": at+3,
                      "counters": {"peers": {"0": {"ack_bytes_read": size, "ack_bytes_written": size,
                                                  "layers": {"control": {"data_bytes_written": size}}}},
                                   "data_bytes_read": size}}
    return rows


def fake_output(root, cfg, i, fault):
    """Seven admitted requests, one post-freeze materialization, distinct per-host clocks."""
    arm = json.loads((root / "arm.json").read_bytes())
    epoch = arm["epoch_us"]
    active = cfg["active"]
    ids = []
    admitted = []
    for rank in range(7):
        origin = active[rank % len(active)]
        sequence = rank // len(active)
        offset = rank * 125_000
        row = local.scheduled_request(cfg["run_id"], origin, sequence, 4, offset)
        ids.append(row["request_id"])
        if origin == i:
            admitted.append(epoch + offset + 10_000)
    if fault == "late-admit" and i == 2:
        admitted[-1] = arm["measurement_end_us"]
    obs = root / f"observer-{i}"
    rows = [{"run_id": cfg["run_id"], "ordinal": 0, "block_id": "A", "view": 2,
             "request_ids": ids[:5], "observed_us": epoch + 900_000},
            {"run_id": cfg["run_id"], "ordinal": 1, "block_id": "B", "view": 3,
             "request_ids": [ids[5]], "observed_us": epoch + 1_010_000},
            {"run_id": cfg["run_id"], "ordinal": 2, "block_id": "C", "view": 4,
             "request_ids": [ids[6]], "observed_us": arm["freeze_us"] + 1}]
    if fault == "fork" and i == 2:
        rows[-1]["block_id"] = "fork"
    if fault != "legacy":
        rows[0].update(proposal_us=epoch + 700_000, commit_us=epoch + 850_000)
        rows[1].update(proposal_us=epoch + 920_000, commit_us=epoch + 1_000_000)
    if fault == "reversed":
        rows[1]["commit_us"] = epoch + 910_000
    if fault == "zero":
        rows.clear()
    (obs / "output.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    evidence = write(obs / "evidence.json", {"test_fixture": True})
    body = {"observer": i, "active": True, "run_id": cfg["run_id"], "finalized_us": arm["freeze_us"] + 100,
            "measurements": {"admitted_us": admitted, "traffic_windows": traffic(arm)}}
    if fault != "legacy":
        body["measurements"]["role_timing"] = {"proposal_verify": role_summary.encode([1000 + i] * (i + 1))}
    final = write(obs / "final.json", {"body": body})
    return {"output_sha256": prep.sha(obs / "output.jsonl"), "evidence_sha256": evidence,
            "final_sha256": final, "admitted": len(admitted), "blocks": len(rows),
            "unique_requests": sum(len(row["request_ids"]) for row in rows),
            "verified_proof_summaries": True, "timeout_certificates": [{"view": 1}] if 0 not in active else []}


class MoonshotRemoteTest(unittest.TestCase):
    def test_local_replica_summary_matches_sql_with_a_censored_tail(self):
        # A single machine permits checking every remote output against the
        # submitting replica's admission. Never do this across host clocks.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = local.controls(4, 8, 1000, 5000, 4, 100)
            run_id = "09" * 32
            ingress = local.write_ingress(root, run_id, settings)
            arm = dict(epoch_us=1000, measurement_end_us=1001000, freeze_us=6001000, run_id=run_id)
            write(root / "arm.json", arm)
            verified = {}
            for i in range(4):
                (root / f"observer-{i}").mkdir()
                verified[str(i)] = fake_output(root, dict(settings, run_id=run_id), i, None)
            args = root, run_id, settings, arm, ingress, verified
            sql = local.reduce_verified_ledgers(*args, require_measurements=True)
            compact = local.reduce_local_replicas(*args)
            self.assertEqual(compact["origin_stages"], sql["origin_stages"])
            for key in ("traffic", "observed_cutoffs_us"):
                self.assertEqual(compact["reduction"][key], sql[key])
            left = compact["reduction"]["cohort"]
            right = sql["cohort"]
            self.assertEqual((left["scheduled"], left["admitted"], left["completed"]), (8, 7, 6))
            for key in ("unadmitted", "admitted_unfinished", "admission_to_output", "scheduled_to_output"):
                self.assertEqual(left[key], right[key])
            for key in ("completion_count", "stability", "admission_tps", "unique_completion_tps"):
                self.assertEqual(left["window"][key], right["window"][key])

            # A remote observer reports a transaction before the origin
            # accepted it. Its own requests would still have valid times.
            path = root / "observer-1/output.jsonl"
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            rows[0]["observed_us"] = arm["epoch_us"] + 505000
            rows[0].update(proposal_us=arm["epoch_us"] + 440000, commit_us=arm["epoch_us"] + 499000)
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            verified["1"]["output_sha256"] = prep.sha(path)
            with self.assertRaisesRegex(ValueError, "prematurely delivered"):
                local.reduce_local_replicas(*args)

    def test_replica_summary_does_not_accept_wrong_modes_or_partial_committees(self):
        for case, drain in (("silent-first-leader", 5000), ("healthy", 0), ("healthy", 5000)):
            controls = local.controls(4, 8, 1000, drain, 4, 100, case=case)
            with self.assertRaisesRegex(ValueError, "complete healthy"):
                local.reduce_local_replicas(None, None, controls, {}, [], {})

    def test_signed_forwarding_requires_every_peer_even_with_zero_drain(self):
        arm = dict(epoch_us=1, measurement_end_us=1001, freeze_us=1001, run_id="test")
        settings = local.controls(4, 8000, 1, 0, 4, 100, dissemination="shared")
        measured = {"admitted_us": [4, 505], "traffic_windows": traffic(arm)}
        measured["traffic_windows"]["after_shutdown"].update(sample_start_us=1004, sample_end_us=1007)
        body = dict(observer=0, active=True, run_id="test", finalized_us=2000, measurements=measured)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "observer-0").mkdir()
            def read():
                final = write(root / "observer-0/final.json", {"body": body})
                return local.signed_measurements(root, 0, arm, dict(final_sha256=final, admitted=2), settings)
            with self.assertRaisesRegex(ValueError, "mode mismatch"):
                read()  # a stale binary cannot silently run local queues
            measured["forwarding"] = dict(sent_batches=1, sent_requests=1, received_batches=0,
                                          inserted_requests=0, already_known=0, rejected_batches=0)
            peers = measured["traffic_windows"]["after_shutdown"]["counters"]["peers"]
            peers.clear()
            for i in ("1", "2", "3"):
                peers[i] = dict(layers={"Dissemination": dict(scheduled_frames=1,
                    scheduled_payload_bytes=56, data_bytes_written=150)}, ack_bytes_read=210, ack_bytes_written=210)
            self.assertEqual(read()[1]["forwarding"]["unsent_at_freeze"], 1)
            peers["1"]["layers"]["Dissemination"]["scheduled_payload_bytes"] = 112
            peers["2"]["layers"]["Dissemination"]["scheduled_payload_bytes"] = 0
            with self.assertRaisesRegex(ValueError, "counters disagree"):
                read()

    def test_forwarding_accounting_and_replica_summary(self):
        config = local.controls(4, 8000, 1, 0, 4, 100, dissemination="shared")
        stats = dict(sent_batches=1, sent_requests=2, received_batches=1, inserted_requests=1,
                     already_known=1, rejected_batches=0, unsent_at_freeze=0,
                     scheduled_payload_bytes=2 * 56 * 3, frame_bytes_written=700)
        split = dict(own_proposer=1, other_proposer=1, other_proposer_validated=1, forwarding=stats)
        report = dict(admitted=2, completed=2, covered=2, leader_path=dict(covered=1))
        def check(detail):
            remote.check_distribution_summary(config, dict(report, shared_dissemination=detail),
                                              dict(forwarding=stats))
        check(split)
        for detail in (None, dict(split, forwarding={}), dict(split, own_proposer=0),
                       dict(split, other_proposer_validated=2), dict(split, other_proposer_validated=0)):
            with self.assertRaisesRegex(ValueError, "dissemination evidence"):
                check(detail)
        for bad in (dict(stats, sent_batches=0), dict(stats, sent_requests=3),
                    dict(stats, received_batches=3), dict(stats, already_known=1200)):
            with self.assertRaisesRegex(ValueError, "batch counts"):
                local.check_forwarding(bad, 2, 56)
        cap = 65536 // 56
        local.check_forwarding(stats, 2 + cap - 1, 56)
        with self.assertRaisesRegex(ValueError, "batch counts"):
            local.check_forwarding(stats, 2 + cap, 56)

    def test_dissemination_reaches_both_local_cli_and_remote_plan(self):
        receipt = {"source_build_receipt": "/bundle/build-receipt.json"}
        for options, interval in [({}, None), ({"dissemination": "local"}, None),
                                  ({"dissemination": "shared"}, 10),
                                  ({"dissemination": "shared", "forward_interval_ms": 37}, 37)]:
            with self.subTest(options=options):
                trial = campaign(n=31, useful=25, options=options)
                effective = trial["effective"]
                effective["network"]["added_one_way_delay_ms"] = 0
                cmd = campaign_adapters.local_command(trial, receipt, "/unused", seconds=1, drain=1)
                with patch.object(sys, "argv", cmd[1:]), patch.object(local, "run") as launch:
                    local.main()
                local_settings = launch.call_args.args[2]
                with patch.object(remote.unified_publication, "bound_hosts", return_value=hosts(31)):
                    remote_settings = remote.plan(trial, PUBLICATION, "observed-wan-v1")["settings"]
                for record in (effective, local_settings, remote_settings):
                    if interval is None:
                        self.assertNotIn("dissemination", record)
                        self.assertNotIn("forward_interval_ms", record)
                    else:
                        self.assertEqual(record["dissemination"], "shared")
                        self.assertEqual(record["forward_interval_ms"], interval)
                self.assertEqual(local_settings, dict(remote_settings, network=local_settings["network"]))

    def test_bad_forwarding_controls_fail_before_build_or_provisioning(self):
        for options in ({"dissemination": "other"}, {"dissemination": None}, {"forward_interval_ms": 5},
                        {"dissemination": "shared", "forward_interval_ms": None},
                        {"dissemination": "shared", "forward_interval_ms": 1001},
                        {"dissemination": "shared", "forward_interval_ms": False}):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "Moonshot"):
                campaign(options=options)

    def test_local_and_remote_dispatch_reject_dropped_or_changed_forwarding(self):
        for change in ("omit", "interval", "enable"):
            trial = campaign(options={} if change == "enable" else {"dissemination": "shared"})
            effective = trial["effective"]
            if change == "omit":
                del effective["dissemination"], effective["forward_interval_ms"]
            elif change == "interval":
                effective["forward_interval_ms"] += 1
            else:
                effective.update(dissemination="shared", forward_interval_ms=10)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "Moonshot dissemination"):
                campaign_adapters.local_command(trial, {"source_build_receipt": "/unused"}, "/unused")
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "Moonshot dissemination"):
                remote.plan(trial, PUBLICATION, "observed-wan-v1")

    def test_local_and_wan_plans_use_the_same_serialized_budget_for_each_tx_size(self):
        receipt = {"source_build_receipt": "/bundle/build-receipt.json"}
        for useful, options, limit in ((25, {}, 1048576), (256, {}, 1048576),
                                       (512, {"max_block_bytes": 1716}, 1716)):
            trial = campaign(n=50, useful=useful, options=options)
            effective = trial["effective"]
            budget = effective["proposal_budget"]
            self.assertEqual(budget["max_transactions"], limit // (useful + 60))
            self.assertEqual(budget["bytes_per_transaction"], useful + 60)
            self.assertEqual(budget["max_block_bytes"], limit)
            self.assertEqual(effective["transport"]["max_outstanding_bytes"], 49 * (4194304 + 89))
            cmd = campaign_adapters.local_command(trial, receipt, "/unused")
            self.assertEqual(cmd[cmd.index("--max-block-bytes") + 1], str(limit))
            self.assertNotIn("--max-block-txs", cmd)
            effective["network"]["added_one_way_delay_ms"] = 0
            with patch.object(remote.unified_publication, "bound_hosts", return_value=hosts(50)):
                selected = remote.plan(trial, PUBLICATION, "observed-wan-v1")
            self.assertEqual(selected["settings"]["max_block_bytes"], limit)
            self.assertNotIn("max_block_txs", selected["settings"])

    def test_bad_moonshot_limits_fail_during_resolution(self):
        for options in ({"max_block_bytes": None}, {"max_block_bytes": 84},
                        {"max_block_bytes": 1000, "max_block_txs": 1},
                        {"max_block_bytes": 65536, "max_wire_bytes": 65536}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                campaign(useful=25, options=options)

    def test_remote_committee_sizes_keep_the_paper_quorum(self):
        for n in (7, 13, 31, 34, 49):
            trial = campaign(n=n)
            trial["effective"]["network"]["added_one_way_delay_ms"] = 0
            with patch.object(remote.unified_publication, "bound_hosts", return_value=hosts(n)):
                selected = remote.plan(trial, PUBLICATION, "observed-wan-v1")
            self.assertEqual(selected["settings"]["quorum"], 2 * ((n - 1) // 3) + 1)
        for n in (8, 20, 48):
            with self.assertRaisesRegex(ValueError, "3f"):
                campaign(n=n)

    def test_fifty_requires_all_34_votes_even_with_a_silent_leader(self):
        for case in ("healthy", "silent-first-leader"):
            trial = campaign(case, n=50)
            trial["effective"]["network"]["added_one_way_delay_ms"] = 0
            with patch.object(remote.unified_publication, "bound_hosts", return_value=hosts(50)):
                selected = remote.plan(trial, PUBLICATION, "observed-wan-v1")
                self.assertEqual(selected["settings"]["quorum"], 34)
                self.assertEqual(selected["settings"]["f"], 16)
                self.assertEqual(len(selected["settings"]["active"]), 50 if case == "healthy" else 49)
                trial["effective"]["committee"]["quorum"] = 33
                with self.assertRaisesRegex(ValueError, "quorum"):
                    remote.plan(trial, PUBLICATION, "observed-wan-v1")

    def test_remote_plan_uses_resolution_and_rejects_inconsistent_publication(self):
        trial = campaign(n=10)
        trial["effective"]["network"]["added_one_way_delay_ms"] = 0
        with patch.object(remote.unified_publication, "bound_hosts", return_value=hosts(10)):
            selected = remote.plan(trial, PUBLICATION, "observed-wan-v1")
            self.assertEqual(selected["settings"]["view_timeout_ms"], 400)
            self.assertEqual(selected["settings"]["quorum"], 7)
            self.assertEqual(selected["settings"]["max_block_txs"], 24)
            self.assertEqual(selected["network"]["mode"], "observed-wan-v1")
            trial["effective"]["network"]["added_one_way_delay_ms"] = 1
            with self.assertRaisesRegex(ValueError, "observed WAN"):
                remote.plan(trial, PUBLICATION, "observed-wan-v1")
            trial["allocation"]["counts"][0] += 1
            with self.assertRaisesRegex(ValueError, "allocation"):
                remote.plan(trial, PUBLICATION, "controlled")
        with patch.object(remote.unified_publication, "bound_hosts", return_value=hosts(3)):
            with self.assertRaisesRegex(ValueError, "distinct advertised host"):
                remote.plan(campaign(), PUBLICATION, "controlled")

    def test_native_keygen_only_retains_one_private_member(self):
        def fake_keygen(cmd, **kwargs):
            folder = Path(cmd[cmd.index("--keygen")+1])
            for i in range(4):
                path = folder / f"node-{i}.json"
                path.write_text(f"private-fixture-{i}")
                path.chmod(0o600)
            return SimpleNamespace(stdout=json.dumps({"public_keys": [f"{i:064x}" for i in range(4)]}))

        for replica in (0, 2):
            with tempfile.TemporaryDirectory() as temp, patch.object(remote.subprocess, "run", fake_keygen):
                root = Path(temp)
                request = {"settings": {"nodes": 4, "active": [1, 2, 3]}, "host": hosts()[replica]}
                self.assertEqual(remote.public_member(root, request), f"{replica:064x}")
                self.assertEqual([x.name for x in (root / "keys").iterdir()], [] if not replica else ["node-2.json"])
                self.assertFalse(any("key" in name for name in remote.evidence_names(replica)))

    def fixture(self, case="healthy", fault=None, *, deferred=False):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        output = base / "controller"
        resolved = campaign(case)
        if deferred:
            resolved["effective"]["duration"]["drain_s"] = 5
            resolved["effective"]["network"].update(added_one_way_delay_ms=0, validator_egress_mbps=1000)
        selected = hosts()
        active = resolved["allocation"]["honest_origins"]
        roots = [base / f"host-{i}" for i in range(4)]
        events = [threading.Event() for _ in roots]
        summaries = {}
        armed = set()
        thread = threading.local()
        owner = self

        def install(connection, root, request, runtime, runtime_sha):
            parent = roots[connection.i]
            parent.mkdir(mode=0o700)
            write(parent / "owner.json", remote.ownership(request))

        def private(host_root, request):
            i = request["host"]["replica"]
            (host_root / "keys").mkdir()
            (host_root / "ingress").mkdir()
            if i in active:
                (host_root / "keys" / f"node-{i}.json").write_text("test-secret")
            return f"{i:064x}"

        def verify(argv, directory, name, timeout):
            if deferred:
                owner.assertFalse(any(path.exists() for path in roots), "verification started before release")
            index = json.loads((directory / remote.ARCHIVE).read_bytes())
            i = index["observers"][0]
            if fault == "bad-signature" and i == 2:
                raise ValueError("invalid native signature")
            owner.assertEqual(argv[1:], ["--protocol", local.PROFILE, "--config", remote.CONFIG,
                                         "--verify-workload-archive", remote.ARCHIVE])
            result = {"run_id": index["run_id"], "verified_observers": [i], "observers": {str(i): summaries[i]}}
            write(directory / (name + ".stdout"), result)
            (directory / (name + ".stderr")).write_bytes(b"")
            return result

        class Network:
            def __init__(self, *args):
                self.network_evidence = {"simulated": True}

            def configure_network(self):
                return self.network_evidence

            def clear_network(self):
                self.network_evidence["cleared"] = True
                self.network_evidence.update(backend="observed-provider-wan-v1",
                    synthetic_network_changes=False, cleanup={"synthetic_network_changes": False})

        class Connection:
            def __init__(self, host):
                self.host = host
                self.i = host["replica"]
                self.directory = roots[self.i]

            def upload(self, source, target):
                target = Path(target)
                owner.assertIn(target.name, (remote.CONFIG, "supervisor.json"))
                target = self.directory / target.name
                shutil.copyfile(source, target)

            def command(self, argv, **kwargs):
                thread.i = self.i
                if argv[-1] == "_rpc":
                    request = json.loads(kwargs["input"])
                    owner.assertNotIn("test-secret", kwargs["input"])
                    value = remote.rpc(request)
                    if request["action"] == "verify" and fault == "altered-stage" and self.i == 2:
                        value["origin_stages"]["total_us"] += 1
                    if request["action"] == "verify" and fault == "altered-role" and self.i == 2:
                        value["origin_stages"]["role_timing"]["proposal_verify"] = role_summary.encode([42])
                    if request["action"] == "arm":
                        owner.assertTrue(all((roots[i] / f"observer-{i}/ready.json").exists() for i in active))
                        armed.add(self.i)
                        events[self.i].set()
                    return SimpleNamespace(stdout=json.dumps(value))
                if argv[-1] == "_export":
                    request = json.loads(kwargs["input"])
                    if fault == "tamper" and self.i == 2:
                        (self.directory / "observer-2/output.jsonl").write_bytes(b"")
                    remote.export(request, kwargs["stdout"])
                    return
                owner.assertEqual(argv[-2], "--request")
                owner.assertIn(self.i, active)
                cfg = json.loads((self.directory / remote.CONFIG).read_bytes())
                own = cfg["nodes"][self.i]
                owner.assertEqual((self.directory / own["key_path"]).read_text(), "test-secret")
                owner.assertEqual(prep.sha(self.directory / own["ingress_path"]), own["ingress_sha256"])
                supervisor = json.loads((self.directory / "supervisor.json").read_bytes())
                pid = self.i + 100
                state = {"pid": pid, "nonce": supervisor["nonce"], "binary_sha256": self.host["binary"]["sha256"]}
                write(self.directory / "process.json", state)
                write(self.directory / own["observer_dir"] / "ready.json",
                      {"pid": pid, "run_id": cfg["run_id"], "protocol": local.PROFILE, "id": self.i, "active": True})
                owner.assertTrue(events[self.i].wait(3))
                summaries[self.i] = fake_output(self.directory, cfg, self.i, fault)
                crashed = fault == "validator-exit" and self.i == 2
                if crashed:
                    kwargs["stderr"].write(b"authorization: do-not-leak\nproposal panic\n")
                state.update(exit_code=int(crashed), owned_group_cleanup={"group_empty": True})
                write(self.directory / "process.json", state)
                kwargs["stdout"].write(json.dumps(dict(state, event="deployment_resource_summary",
                                                       budget=self.host["budget"], timed_out=False)).encode())

        with patch.object(remote.unified_publication, "bound_hosts", return_value=selected), \
             patch.object(remote, "install", install), patch.object(remote, "public_member", private), \
             patch.object(remote, "NativeNetwork", Network), patch.object(local, "run_json_cli", verify), \
             patch.object(local, "clock_us", lambda: (thread.i + 1) * 10**12), \
             patch.object(native, "check_artifacts", return_value={}), \
             patch.object(native, "checked_root", lambda request: roots[request["host"]["replica"]]), \
             patch.object(remote.remote_worker, "owned_state", lambda path, nonce: json.loads(path.read_bytes())), \
             patch.object(native, "fleet_runtime", install), \
             patch.object(native.adaptive_drain, "remote", return_value={"ready": [], "release_sent": []}):
            result = remote.run(resolved, PUBLICATION, output, connection_factory=Connection,
                                network_mode="observed-wan-v1" if deferred else "controlled",
                                defer_verification=deferred)
        self.assertEqual(armed, set(active), result.get("error"))
        self.assertTrue(result["network"]["cleared"])
        self.assertFalse(any((root / "keys").exists() for root in roots))
        self.assertFalse(list(output.rglob("node-*.json")))
        self.assertNotIn("test-secret", (output / "result.json").read_text())
        if deferred:
            self.assertEqual(result["status"], "captured", result.get("error"))
            self.assertNotIn("reduction", result)
            for root in roots:
                shutil.rmtree(root)
            with patch.object(remote.unified_publication, "validate_binding"), \
                 patch.object(remote.native_capture, "verifier", return_value={"cli": "/local/verified-cli"}), \
                 patch.object(local, "run_json_cli", verify):
                result = remote.verify_captured(output, json.loads(json.dumps(result)), {})
        return result, output

    def test_offline_verification_requires_all_replicas_and_signed_materialization(self):
        result, output = self.fixture(deferred=True)
        self.assertEqual(result["status"], "completed")
        cohort = result["reduction"]["cohort"]
        self.assertEqual((cohort["scheduled"], cohort["admitted"], cohort["completed"]), (8, 7, 6))
        self.assertFalse(list(output.glob("replay-*")))
        with self.assertRaisesRegex(ValueError, "invalid native signature"):
            self.fixture(deferred=True, fault="bad-signature")
        with self.assertRaises(ValueError):
            self.fixture(deferred=True, fault="tamper")

    def test_nonzero_exit_keeps_stderr_and_separates_cleanup_from_trial_success(self):
        result, output = self.fixture(fault="validator-exit")
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["process_failures"], {2: 1})
        self.assertNotIn("cleanup_errors", result)
        self.assertEqual(result["trial_cleanup"], {"hosts": list(range(4)), "processes_stopped": True,
                                                   "network_restored": True})
        stderr = result["failure_logs"][2]["node.stderr"]
        self.assertEqual((output / stderr["file"]).read_text(), "[redacted]\nproposal panic\n")
        self.assertNotIn("proposal panic", (output / "result.json").read_text())

    def test_host_local_admission_and_censoring_with_full_signed_prefix_check(self):
        for case, n in [("healthy", 4), ("silent-first-leader", 3)]:
            result, out = self.fixture(case)
            self.assertEqual(result["status"], "completed", result.get("error"))
            self.assertTrue(result["reduction"]["progress_qualified"])
            cohort = result["reduction"]["cohort"]
            self.assertEqual([cohort[k] for k in ("scheduled", "admitted", "completed", "unadmitted",
                                                 "unfinished", "admitted_unfinished")], [8, 7, 6, 1, 2, 1])
            self.assertEqual(cohort["admission_to_output"]["p99"]["status"], "censored")
            self.assertEqual(cohort["admission_to_output"]["p50"]["value_ms"], 640)
            self.assertEqual(cohort["scheduled_to_output"]["p50"]["value_ms"], 650)
            self.assertEqual(cohort["window"]["unique_completion_tps"], 5)
            self.assertEqual(cohort["window"]["pending_at_end"], 2)
            self.assertEqual(cohort["all_correct_collection"]["completed"], 6)
            self.assertEqual(result["stage_run_id"], result["nonce"])
            stages = stage_summary.merge(result["origin_stages"], local.PROFILE, result["nonce"],
                                         result["correct_replicas"], expected=cohort)
            self.assertEqual(stages["covered"], 6)
            self.assertEqual(stages["total_us"], 3_575_000)
            timing = stages["role_timing"]
            self.assertEqual(set(timing["operations"]), {"proposal_verify"})
            peer = timing["operations"]["proposal_verify"]
            self.assertEqual(peer["observers"], n)
            self.assertEqual(peer["count"], 10 if n == 4 else 9)
            for key, ops in timing["per_replica"].items():
                self.assertEqual(ops["proposal_verify"]["total_ns"], (1000 + int(key)) * (int(key) + 1))
            self.assertEqual([s["sum_us"] for s in stages["stages"]], [2_485_000, 830_000, 260_000])
            self.assertEqual(stages["excluded"], {"unadmitted": 1, "unfinished": 1})
            self.assertEqual(len(result["agreement"]["verified_observers"]), n)
            self.assertTrue((out / "cohorts.sqlite").is_file())
            self.assertEqual(campaign_traffic.normalize(local.PROFILE, result)["traffic_measurement_written_bytes"], n*200)
            for obs in result["reduction"]["observers"].values():
                self.assertEqual(obs["late_ordered_blocks"], 1)

    def test_zero_output_retained_for_healthy_only(self):
        result, _ = self.fixture(fault="zero")
        self.assertEqual(result["status"], "completed", result.get("error"))
        self.assertFalse(result["reduction"]["progress_qualified"])
        cohort = result["reduction"]["cohort"]
        self.assertEqual(cohort["window"]["unique_completion_tps"], 0)
        self.assertEqual(cohort["unfinished"], 8)
        self.assertEqual(cohort["admission_to_output"]["p50"]["status"], "censored")
        result, _ = self.fixture("silent-first-leader", "zero")
        self.assertEqual(result["status"], "failed")
        self.assertIn("materialized progress", result.get("error", ""))

    def test_missing_or_backward_measurements_do_not_change_verified_coverage(self):
        for fault, reason, count in [("legacy", "missing_boundary", 6),
                                     ("reversed", "nonsequential_local_boundaries", 1)]:
            result, _ = self.fixture(fault=fault)
            self.assertEqual(result["status"], "completed", result.get("error"))
            stages = stage_summary.merge(result["origin_stages"], local.PROFILE, result["nonce"],
                                         result["correct_replicas"], expected=result["reduction"]["cohort"])
            self.assertEqual(stages["completed"], 6)
            self.assertEqual(stages["covered"], 6 - count)
            self.assertEqual(stages["excluded"][reason], count)
            if fault == "legacy":
                self.assertIsNone(stages["mean_ms"])
                self.assertNotIn("role_timing", stages)

    def test_isolated_worker_runtime_reproduces_replica_summary(self):
        result, out = self.fixture()
        self.assertEqual(result["status"], "completed", result.get("error"))
        runtime = json.loads((out / "plan.json").read_bytes())["runtime"]
        guest = out / "controller"
        guest.mkdir()
        prep.unpack_verified(out / "runtime.tar", guest, runtime["sha256"])
        command = """
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path("controller/scripts").resolve()))
from moonshot_remote import local
result = json.loads(Path("result.json").read_bytes())
print(json.dumps(local.replica_stages(
    Path("."), 0, result["nonce"], result["arms"]["0"]["arm"],
    result["collection"]["0"]["observer"], result["controls"], result["ingress"][0]["sha256"])))
"""
        data = subprocess.check_output([sys.executable, "-I", "-S", "-B", "-c", command], cwd=out, timeout=20)
        self.assertEqual(json.loads(data), result["origin_stages"][0])

    def test_failed_replay_tampering_fork_and_cutoff_each_fail_closed(self):
        for fault, message in (("bad-signature", "invalid native signature"), ("tamper", "observer files changed"),
                               ("altered-stage", "latency summaries disagree"),
                               ("altered-role", "latency summaries disagree"),
                               ("fork", "disagrees on ordered block"), ("late-admit", "admission outside")):
            with self.subTest(fault=fault):
                result, _ = self.fixture(fault=fault)
                self.assertEqual(result["status"], "failed")
                self.assertIn(message, result.get("error", ""))
                self.assertNotIn("agreement", result)
                self.assertNotIn("cleanup_errors", result)


if __name__ == "__main__":
    unittest.main()

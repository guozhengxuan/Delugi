"""Offline crash forensics and independent cleanup checks. No remote connections."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import campaign_adapters
import common_cloud_worker as worker
import common_sustained_remote as sustained
import failure_logs as logs
import remote_native as native

NONCE = "f" * 32
BINDING = "b" * 64
NETWORK = dict(backend="observed-provider-wan-v1", synthetic_network_changes=False,
               cleanup={"synthetic_network_changes": False})
CLEAN = dict(hosts=[0, 1, 2, 3], processes_stopped=True, network_restored=True)


class FailureLogs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.host = self.root / "host"
        self.host.mkdir()
        self.result = {"status": "failed", "nonce": NONCE}

    def test_raptr_worker_closed_run_private_tail_and_final_allowlist(self):
        request = dict(action="failure-logs", nonce=NONCE)
        self.host.joinpath("request.json").write_text(json.dumps(dict(
            protocol="raptr", nonce=NONCE, replica=2, configuration_sha256=BINDING)))
        self.host.joinpath("node.stderr").write_bytes(
            b"old line\n" * 8000 + b"password=do-not-leak\n" + b"0" * 64 +
            b"\nthread panicked at line 42\xff\n")
        self.host.joinpath("verifier.stderr").write_text("native rejection\n")
        final = self.host / "replicas/node-2/final.json"
        final.parent.mkdir(parents=True)
        body = dict(status="failed", id=2, run_id=NONCE * 2, configuration_sha256=BINDING,
                    error="transport failed", async_transport={"terminal_error": "queue capacity exceeded"},
                    output_snapshot={"pending_transactions": 98765, "other": "do-not-leak"},
                    executor_at_cleanup={"failure": {"Panicked": "division by zero"}, "panicked": 1,
                                         "anything": "do-not-leak"}, files=["do-not-leak"])
        final.write_text(json.dumps(dict(signer=2, body=body, body_bcs_hex="do-not-leak")))
        with patch.object(worker, "root_for", return_value=self.host):
            with self.assertRaises(ValueError):
                worker.rpc(request)
            self.host.joinpath("aborted.json").write_text(json.dumps(dict(nonce=NONCE)))
            reply = worker.rpc(request)
            self.assertNotIn("do-not-leak", json.dumps(reply))
            self.assertNotIn("0" * 64, json.dumps(reply))
            logs.collect(self.root, self.result, {2}, fetch=lambda _: reply, binding=BINDING, raptr=True)
            body["run_id"] = "wrong"
            final.write_text(json.dumps(dict(signer=2, body=body)))
            self.assertIsNone(worker.rpc(request)["files"]["final-errors.json"])
            with final.open("wb") as stream:
                stream.truncate(logs.FINAL_LIMIT + 1)
            self.assertIsNone(worker.rpc(request)["files"]["final-errors.json"])
        self.assertNotIn("panicked", json.dumps(self.result))
        records = self.result["failure_logs"][2]
        node = records["node.stderr"]
        self.assertTrue(node["tail_truncated"])
        self.assertLessEqual(node["bytes"], logs.TAIL)
        path = self.root / node["file"]
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(node["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertIn("thread panicked at line 42", path.read_text())
        detail = json.loads((self.root / records["final-errors.json"]["file"]).read_text())
        self.assertEqual(detail["executor_at_cleanup"]["panic"], "division by zero")
        self.assertEqual(detail["async_transport.terminal_error"], "queue capacity exceeded")
        self.assertEqual(detail["output_snapshot"], {"pending_transactions": 98765})
        self.assertFalse(detail["verified"])
        self.assertFalse(records["supervisor.stderr"]["available"])

    def test_raptr_pending_trace_failure_is_diagnostic_only(self):
        final = self.host / "replicas/node-2/final.json"
        final.parent.mkdir(parents=True)
        pending = final.with_name("final.pending.json")
        body = dict(status="failed", id=2, run_id=NONCE * 2, configuration_sha256=BINDING,
                    error="latency trace export incomplete", files=["do-not-leak"])

        def errors():
            return logs.remote(self.host, 2, NONCE, BINDING, raptr=True)["files"]["final-errors.json"]

        def receipt(**updates):
            return json.dumps(dict(signer=2, body=dict(body, **updates)))

        for invalid in [receipt(status="completed"), receipt(configuration_sha256="wrong")]:
            pending.write_text(invalid)
            self.assertIsNone(errors())
        pending.write_text(receipt())
        self.assertEqual(json.loads(errors()["text"]), dict(
            status="failed", verified=False, provisional_receipt=True, error=body["error"]))
        final.write_text(receipt(status="completed", error=None))
        self.assertEqual(json.loads(errors()["text"]), dict(status="completed", verified=False))
        final.write_text("truncated")
        self.assertIsNone(errors())

    def test_reject_nonregular_sources_wrong_binding_and_destination_traversal(self):
        self.assertNotIn("sensitive-suffix", logs._record(logs.TAIL + 1, b"sensitive-suffix\n")["text"])
        key = self.root / "private.key"
        key.write_text("do-not-leak")
        (self.host / "node.stderr").symlink_to(key)
        os.link(key, self.host / "supervisor.stderr")
        os.mkfifo(self.host / "verifier.stderr")
        (self.host / "replicas").symlink_to(self.root)
        response = logs.remote(self.host, 1, NONCE, BINDING, raptr=True)
        self.assertTrue(all(x is None for x in response["files"].values()))
        forged = dict(response, files={"../private.key": {"source_bytes": 1, "text": "x"}})
        logs.collect(self.root, self.result, {0, 1, 2, 3}, binding=BINDING, raptr=True,
                     fetch=lambda i: [response, forged, dict(response, replica=2, binding="wrong")][i])
        self.assertTrue(all(r.get("remote_unavailable") for r in self.result["failure_logs"].values()))
        self.assertEqual(list((self.root / "failure-logs").iterdir()), [])
        self.assertEqual(key.read_text(), "do-not-leak")
        (self.host / "failure-logs").symlink_to(self.root)
        another = self.result.copy()
        logs.collect(self.host, another, {1}, fetch=lambda _: response, binding=BINDING, raptr=True)
        self.assertTrue(another["failure_logs_unavailable"])

    def test_native_role_logs_are_bound_to_the_saved_plan(self):
        (self.host / "logs").mkdir()
        for name in ("validator.log", "primary.log", "worker-0.log", "application.log"):
            (self.host / "logs" / name).write_text("fatal worker error\n")
        (self.host / "verification.stderr").write_text("invalid final evidence\n")
        req = dict(protocol="autobahn", nonce=NONCE, host=dict(replica=0), plan_sha256=BINDING)
        (self.host / "run.json").write_text(json.dumps(req))
        with patch.object(native, "checked_root", return_value=self.host):
            saved = native.rpc(req | {"action": "failure-logs"})
            for name in logs.NATIVE:
                self.assertTrue(saved["files"][name]["text"])
            with self.assertRaises(ValueError):
                native.rpc(req | {"action": "failure-logs", "host": dict(replica=1)})

    def raptr_fixture(self, defect=None):
        out = self.root / (defect or "failed")
        trial = {"nodes": 4, "case": "healthy", "effective": {
            "total_honest_input_tps": 50000, "duration": {"measure_s": 30, "drain_s": 5},
            "useful_transaction_bytes": 25, "timing": {"Delta_ms": 2000},
            "network": {"added_one_way_delay_ms": 0, "validator_egress_mbps": 1000}}}
        hosts = [{"replica": i, "advertised": f"10.1.1.{i+1}:8000", "budget": {},
                  "artifact": {"binary_sha256": "a"*64, "directory": "/fixture"}} for i in range(4)]
        calls = []
        self.host.joinpath("node.stderr").write_text("caught overload\n")

        class Connection:
            def __init__(self, host):
                self.i = host["replica"]

            def preflight(self):
                return {}

            def rpc(inner, request):
                i, action = inner.i, request["action"]
                calls.append((i, action))
                if action == "keygen":
                    return {"files_hex": {"committee.json": "7b7d", "genesis-ledger.bcs": "00",
                                          **{f"key-{j}.json": "01" for j in range(4)}}}
                if action == "prepare":
                    inner.binding = request["configuration_sha256"]
                if action in ("abort", "status"):
                    row = dict(nonce=request["nonce"], cleanup_confirmed=True, exit_code=int(i == 2),
                               status="failed" if i == 2 else "completed",
                               owned_group_cleanup={"group_empty": True})
                    if action == "status":
                        return {"resource-summary": row}
                    if defect == "aborted":
                        row["aborted"] = True
                    if i == 1:
                        if defect == "missing":
                            raise TimeoutError("no confirmation")
                        if defect == "malformed":
                            return None
                        if defect == "live":
                            row["owned_group_cleanup"]["group_empty"] = False
                        if defect == "stale":
                            row["nonce"] = "wrong"
                    return row
                if action == "failure-logs":
                    if defect == "lost-stderr":
                        raise ValueError("do-not-leak")
                    return logs.remote(self.host, i, request["nonce"], inner.binding, raptr=True)
                return {}

        intercept = {"interrupt": KeyboardInterrupt, "exit": SystemExit}
        with patch.object(sustained, "NativeNetwork") as network, \
                patch.object(sustained.adaptive_drain, "remote", return_value={},
                             side_effect=intercept.get(defect)):
            network.return_value.network_evidence = dict(NETWORK)
            if defect == "network":
                network.return_value.clear_network.side_effect = RuntimeError("cannot clear")
            if defect in intercept:
                with self.assertRaises(intercept[defect]):
                    sustained.run_raptr(trial, {"hosts": hosts}, out, Connection, log_sample_hosts=0)
            else:
                sustained.run_raptr(trial, {"hosts": hosts}, out, Connection, log_sample_hosts=0)
        result = json.loads((out / "result.json").read_text())
        self.assertEqual(result["status"], "failed")
        self.assertNotIn("caught overload", json.dumps(result))
        self.assertNotIn("do-not-leak", json.dumps(result))
        self.assertNotIn("authentication", result)
        self.assertEqual(sorted(i for i, a in calls if a == "abort"), list(range(4)))
        return result, out, calls

    def test_unsampled_failed_process_is_retained_before_verification(self):
        result, out, calls = self.raptr_fixture()
        self.assertEqual([i for i, a in calls if a == "failure-logs"], [2])
        self.assertEqual(result["process_failures"], {"2": 1})
        self.assertEqual(result["trial_cleanup"], CLEAN)
        record = result["failure_logs"]["2"]["node.stderr"]
        self.assertEqual((out / record["file"]).read_text(), "caught overload\n")
        self.assertIn("completion/cleanup failed", result["error"])
        result, _, _ = self.raptr_fixture("lost-stderr")
        self.assertTrue(result["failure_logs"]["2"]["remote_unavailable"])
        self.assertIn("completion/cleanup failed", result["error"])
        result, _, _ = self.raptr_fixture("aborted")
        self.assertNotIn("process_failures", result)
        self.assertTrue(result["failure_logs"]["2"]["node.stderr"]["available"])

    def test_unknown_cleanup_or_interrupted_controller_never_qualifies(self):
        for defect in ("missing", "live", "stale", "malformed", "network", "interrupt", "exit"):
            with self.subTest(defect=defect):
                result, _, _ = self.raptr_fixture(defect)
                self.assertNotIn("trial_cleanup", result)

    def test_controlled_links_require_all_restored_and_no_echo_leaks(self):
        network = {"cleanup":{i:dict(phase="cleared",cleanup=dict(restored_default=True))
                              for i in range(4)}}
        logs.confirm_cleanup(self.result, range(4), network)
        self.assertEqual(self.result.pop("trial_cleanup"), CLEAN)
        network["cleanup"][2]["cleanup"]["restored_default"] = False
        logs.confirm_cleanup(self.result, range(4), network)
        self.assertNotIn("trial_cleanup", self.result)
        logs.confirm_cleanup(self.result, range(4), NETWORK | {"echo_cleanup_errors":["unconfirmed"]})
        self.assertNotIn("trial_cleanup", self.result)

    def test_delugi_requires_every_resource_summary_and_closed_tunnels(self):
        config = json.loads((ROOT / "benchmark/configs/compact-campaign.native-services.json").read_text())
        resolved = campaign_adapters.resolve(config, "delugi", 4, 100, "healthy")
        verifier = {"binary": "/fixture/node", "build_receipt": "/fixture/receipt"}
        for closed, spontaneous in ((True, True), (False, True), (True, False)):
            def trial(_binary, directory, *_args, **_kwargs):
                directory.mkdir()
                (directory / "replica-2.stderr").write_text("native output failure\n")
                children = [dict(id=i, exit_code=int(i == 2),
                                 exit_before_cleanup=int(i == 2) if spontaneous else None) for i in range(4)]
                machines = {i: dict(resource_summary=dict(nonce=NONCE, exit_code=int(i == 2),
                                owned_group_cleanup=dict(group_empty=True))) for i in range(4)}
                return dict(status="failed", children=children, deployment=dict(nonce=NONCE, machines=machines),
                            deployment_cleanup=dict(nonce=NONCE, tunnels_closed=closed))
            with patch("run_network.verify_shared_delugi_build"), \
                    patch("run_network.archive_shared_delugi_build", return_value={}), \
                    patch("spec_provenance.archive_current_spec", return_value={}), \
                    patch("spec_provenance.verify_spec_unchanged"), \
                    patch.object(sustained, "DelugiDeployment") as deploy, \
                    patch.object(sustained.delugi, "run_trial", side_effect=trial):
                deploy.return_value.nonce = NONCE
                deploy.return_value.network_evidence = NETWORK
                out = self.root / f'{closed}-{spontaneous}'
                result = sustained.run_delugi(resolved, {"hosts": []}, verifier, out)
                self.assertEqual(result.get("trial_cleanup"), CLEAN if closed else None)
                self.assertEqual(result.get("process_failures"), {2: 1} if spontaneous else None)
                record = result["failure_logs"][2]["node.stderr"]
                self.assertIn("native output failure", (out / record["file"]).read_text())


if __name__ == "__main__":
    unittest.main()

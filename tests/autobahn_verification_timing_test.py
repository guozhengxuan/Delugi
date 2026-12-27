"""Local checks for diagnostic phase boundaries in the Autobahn supervisor."""
from contextlib import ExitStack, nullcontext
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import remote_native as remote


class VerificationTiming(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.log = self.root / "verification.stderr"

    def host(self, *, profile="autobahn", reject=False):
        cfg = dict(startup_seconds=1, duration=1, warmup=0, drain=5, case="healthy",
                   crypto_meter="off", threshold_signatures=True, correct=list(range(4)),
                   faulty=[], rates=[100]*4, omit_replica=None, pause_replica=None)
        request = {"protocol": profile, "settings": cfg, "nonce": "a"*32, "ips": [],
                   "build_recipe": {"kind": remote.unified.KIND}, "endpoint": {"control_port": None},
                   "host": {"replica": 0, "native_binaries": {"cli": {"path": "private-command"}}}}
        launches = []
        for role in ("primary", "worker-0"):
            remote.prep.json_file(self.root / "observer" / role / "io.json", {"written_bytes": 1})
            launches.append((role, [role], {}))
        processes = [Mock(pid=i, **{"poll.return_value": None, "wait.return_value": 0}) for i in range(3)]
        proof = Mock(return_value={"proof": "ok"})
        if reject:
            proof.side_effect = ValueError("sensitive verifier output")
        archive = Mock(return_value=Mock(index_sha256="a"*64))
        with ExitStack() as stack:
            def stub(module, key, **kwargs):
                return stack.enter_context(patch.object(module, key, **kwargs))
            stub(remote, "checked_root", return_value=self.root)
            stub(remote, "check_artifacts", return_value={})
            stub(remote.native, "launches", return_value=launches)
            stub(remote.native, "fault_environment", return_value={})
            stub(remote.native, "application", return_value=["application"])
            stub(remote.subprocess, "Popen", side_effect=processes)
            stub(remote.socket, "create_connection", return_value=nullcontext())
            stub(remote.time, "clock_gettime_ns", side_effect=range(0, 100_000_000_000, 2_000_000_000))
            stub(remote.os, "kill")
            stub(remote.proofs, "await_stopped")
            stub(remote.proofs, "capture_threshold", return_value={})
            stub(remote.proofs, "verify_autobahn", new=proof)
            stub(remote.proofs, "autobahn_stages", return_value={})
            stub(remote.native, "archive_ledger", new=archive)
            code = remote.run_host(request)
        proof.assert_called_once()
        self.assertEqual(processes[-1].wait.call_args_list[0].kwargs, {"timeout": 120})
        self.assertEqual(archive.call_count, int(not reject))
        self.assertEqual(code, int(reject))
        result = json.loads((self.root / "result.json").read_text())
        self.assertEqual(result["status"], "failed" if reject else "completed")
        return result

    def test_autobahn_phase_order_and_cpu_accounting(self):
        result = self.host()
        rows = [json.loads(line) for line in self.log.read_text().splitlines()]
        phases = ["await_stopped", "wait_ledger", "capture_threshold", "check_validator_logs",
                  "verify_autobahn", "origin_stages", "archive_ledger"]
        self.assertEqual([(r["phase"], r["event"]) for r in rows],
                         [(p, event) for p in phases for event in ("start", "finished")])
        self.assertEqual(self.log.stat().st_mode & 0o077, 0)
        self.assertNotIn("private-command", self.log.read_text())
        for start, end in zip(rows[::2], rows[1::2]):
            self.assertEqual(end["elapsed_ns"], end["monotonic_ns"] - start["monotonic_ns"])
            for key in ("elapsed_ns", "process_cpu_ns", "reaped_child_cpu_us"):
                self.assertGreaterEqual(end[key], 0)
        self.assertEqual(result["native_output"], {"proof": "ok"})

    def test_failed_blip_replay_retains_only_phase_and_timing(self):
        self.host(profile="autobahn-blips", reject=True)
        files = remote.failure_logs.remote(self.root, 0, "a"*32, "b"*64)["files"]
        trace = files["verification.stderr"]["text"]
        self.assertNotIn("sensitive verifier output", trace)
        end = json.loads(trace.splitlines()[-1])
        self.assertEqual((end["phase"], end["event"]), ("verify_autobahn", "failed"))

    def test_start_is_visible_during_work_and_write_failure_is_nonfatal(self):
        with self.log.open("xb") as stream:
            with remote._verification_phase(stream.fileno(), "archive_ledger"):
                self.assertEqual(json.loads(self.log.read_text())["event"], "start")
        with patch.object(os, "write", side_effect=OSError("disk full")):
            with remote._verification_phase(12345, "archive_ledger"):
                pass
            with self.assertRaisesRegex(ValueError, "verifier rejected"):
                with remote._verification_phase(12345, "verify_autobahn"):
                    raise ValueError("verifier rejected")

    def test_existing_link_is_never_written_and_does_not_bypass_verification(self):
        other = self.root / "another-file"
        other.write_text("unchanged")
        self.log.symlink_to(other)
        self.host(reject=True)
        self.assertEqual(other.read_text(), "unchanged")


if __name__ == "__main__":
    unittest.main()

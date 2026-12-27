"""Native publication launch and evidence contracts, entirely offline."""
import base64
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import remote_native as remote
from mysticeti_wal_test import PrefixFixture

native, proofs = remote.native, remote.proofs


class UnifiedNativeEvidence(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.output = Path(temporary.name).resolve()
        self.host = self.output / "host-0"
        self.host.mkdir()
        self.values = dict(population_profile="compact-n10-n50-v1", rate=1001, duration=60,
                           warmup=0, case="silent-first-leader", faulty=[1])

    def test_host_waits_for_stop_before_verifying_evidence(self):
        child = SimpleNamespace(pid=42, poll=lambda: None)
        with patch.object(Path, "read_text", side_effect=["42 (node) S 1", "42 (node) T 1"]), \
                patch.object(proofs.time, "sleep") as wait:
            proofs.await_stopped([child])
            wait.assert_called_once()
        with self.assertRaisesRegex(RuntimeError, "stop was not confirmed"):
            proofs.await_stopped([SimpleNamespace(pid=42, poll=lambda: 1)])

    def test_blip_compact_placement_election_and_proof_owner(self):
        protocol = "autobahn-blips"
        roles = remote.unified.recipe(protocol)["binaries"]
        for size in (4, 10, 50):
            cfg = native.settings(self.values, size, protocol)
            self.assertEqual(sum(cfg["counts"]), 60060)
            self.assertEqual(cfg["counts"][1], 0)
            self.assertLessEqual(max(cfg["counts"]) - min(cfg["counts"][i] for i in cfg["correct"]), 1)
        keys = iter(reversed(range(size)))

        def generate(argv, **kwargs):
            self.assertEqual(argv[:3], ["autobahn-blips-native", "generate_keys", "--filename"])
            public = base64.b64encode(bytes([next(keys)]) * 32).decode()
            Path(argv[-1]).write_text(json.dumps({"name": public}))
            return SimpleNamespace(stdout="")

        ips = [f"10.0.0.{i+1}" for i in range(size)]
        files = native.generate(protocol, self.host, ips, roles, cfg, "run", run=generate)
        self.assertEqual([p.name for p in files[1]], ["key-1.json", "committee.json", "parameters.json"])
        first = native.first_leader_record(protocol, self.host, 1)
        self.assertEqual(base64.b64decode(first["author"]), bytes([2]) * 32)
        parameters = json.loads(files[1][-1].read_bytes())
        self.assertEqual(parameters["asynchrony_type"], [])
        self.assertFalse(parameters["simulate_asynchrony"])
        primary, worker = native.launches(protocol, self.host, 0, roles, cfg, sys.executable, 1)
        flag = "DELUGI_AUTOBAHN_SLOT_EVIDENCE"
        self.assertEqual(primary[2][flag], str(self.host / "observer/proofs"))
        self.assertNotIn(flag, native.child_environment(protocol, worker[2], inherited={flag: "wrong"}))
        args = native.application(protocol, self.host, 0, cfg, sys.executable, 1)
        self.assertEqual(args[args.index("--global-rate")+1], "1001")

    def test_mysticeti_native_placement_low_offered_rate(self):
        cfg = native.settings(dict(self.values, rate=1, duration=1), 4, "mysticeti")
        roles = remote.unified.recipe("mysticeti-c")["binaries"]

        def genesis(argv, **kwargs):
            self.assertEqual(argv[:2], ["mysticeti-c-native", "benchmark-genesis"])
            directory = Path(argv[argv.index("--working-directory")+1])
            directory.mkdir()
            for name in ["committee", "public-config", *[f"private-config-{i}" for i in range(4)]]:
                (directory / f"{name}.yaml").touch()
            return SimpleNamespace(stdout="")

        files = native.generate("mysticeti", self.host, [f"10.0.0.{i+1}" for i in range(4)],
                                roles, cfg, "run", run=genesis)
        parameters = (self.host / "fixture/node-parameters.yaml").read_text()
        for setting in ("enable_synchronizer: false", "wave_length: 3", "number_of_leaders: 2", "wal_fsync: false"):
            self.assertIn(setting, parameters)
        self.assertEqual(cfg["counts"], [1, 0, 0, 0])
        self.assertIn("load: 1", files[2][-1].read_text())
        env = native.launches("mysticeti", self.host, 2, roles, cfg, sys.executable, 1)[0][2]
        self.assertEqual(env["BENCHMARK_HONEST_ORIGINS"], "0,2,3")
        self.assertEqual(env["BENCHMARK_GLOBAL_RATE"], "1")
        self.assertEqual(env["BENCHMARK_RECEIPT_COUNTS"], "1,0,0,0")
        self.assertEqual(env["BENCHMARK_RECEIPT_ORIGIN"], "2")
        self.assertEqual(env["BENCHMARK_RECEIPT_REQUEST"], str(self.host / "receipt-request"))

    def test_mysticeti_frozen_signed_prefix_matches_streamed_details(self):
        host = self.host
        fixture = PrefixFixture(host)
        self.addCleanup(fixture.close)
        known = b"\0" * 8 + b"DLGCOH01" + struct.pack("<QQQ", 0, 0, 8) + bytes(range(8))
        ref, raw = fixture.block(1, [known])
        fixture.append(ref, raw, [known])
        fixture.save()
        genesis = host / "fixture/genesis"
        (genesis / "storage-0").mkdir(parents=True)
        fixture.path.rename(genesis / "storage-0/wal")
        (genesis / "committee.yaml").write_text("".join("  public_key:\n" + "".join(
            f"  - {v}\n" for v in public) for public in fixture.keys))
        (host / "receipt").rename(host / "observer")
        cfg = {"correct": [0], "useful_bytes": 8, "counts": [1, 1], "deadline_ms": 10}
        identity = fixture.journal[1]["request_id"]
        rows = [dict(fixture.fixture.start, event="start", elapsed_us=0, rate=1000),
                dict(event="admitted", request_id=identity, elapsed_us=1),
                dict(event="batch_ready", request_id=identity, elapsed_us=2),
                dict(fixture.journal[0], elapsed_us=3),
                dict(fixture.journal[1], elapsed_us=4, origin_eligible=True)]
        (host / "cohort.jsonl").write_text("".join(json.dumps(row)+"\n" for row in rows))
        self.assertGreater(proofs.wait_mysticeti_start(host, []), 0)
        proofs.freeze_mysticeti(host, [])
        row = proofs.verify_mysticeti(host, 0, cfg)
        self.assertEqual(row["frozen_us"], 5001)
        self.assertEqual(row["declared_observed_us"], 5000)
        archive = native.archive_ledger("mysticeti", host, 0, cfg, 0, frozen_us=row["frozen_us"])
        result = native.reduce_archives([archive], cfg, self.output)
        result["hosts"] = {0: {"result": {"native_output": row}}}
        proofs.reconcile(self.output, "mysticeti", cfg, {0: archive}, result)
        self.assertEqual(result["agreement"]["native_order_fidelity"]["status"], "verified")
        self.assertEqual(result["observer_finite_output_receipt"]["all_correct_completed"], 1)
        self.assertFalse(result["comparison_eligible"])
        result["finite_output_receipt"]["origins"][0]["admitted"] = 0
        with self.assertRaisesRegex(ValueError, "per-origin"):
            proofs.reconcile(self.output, "mysticeti", cfg, {0: archive}, result)
        archive.ledgers[0]["observed_us"] = 5000
        with self.assertRaisesRegex(ValueError, "cutoff"):
            proofs.reconcile(self.output, "mysticeti", cfg, {0: archive}, result)

    def test_autobahn_verification_binds_profile_replica_and_transferred_output(self):
        host = self.host
        (host / "fixture").mkdir()
        (host / "fixture/committee.json").write_text("{}")
        (host / "observer/proofs").mkdir(parents=True)
        (host / "ledger.json").write_text("{}")
        cfg = dict(correct=[0], counts=[1, 0, 0, 0])
        protocol = "autobahn-blips"

        def verify(argv, **kwargs):
            self.assertTrue(kwargs["check"])
            self.assertEqual(argv[:4], ["autobahn-node", "--protocol", protocol, "--config"])
            self.assertEqual(argv[-2], "--verify-workload-ledger")
            self.assertTrue(Path(argv[-1]).samefile(host / "ledger.json"))
            config = json.loads(Path(argv[4]).read_bytes())
            directory = Path(config["directory"])
            self.assertTrue((directory / "observer-0/proofs").samefile(host / "observer/proofs"))
            self.assertEqual(config["committee_sha256"], remote.prep.sha(directory / "committee.json"))
            proof = {"schema": "autobahn-verified-output-v1", "profile": protocol,
                     "replicas": [{"id": 0, "transactions": 1, "output_sha256": "a"*64,
                                   "complete_slots": 1, "fast_slots": 1, "slow_slots": 0, "slot_cuts": ["a"*64]}]}
            return SimpleNamespace(stdout=json.dumps(proof))

        with patch.object(subprocess, "run", side_effect=verify):
            row = proofs.verify_autobahn(host, 0, cfg, protocol, "autobahn-node")
            with self.assertRaisesRegex(ValueError, "disabled fast path"):
                proofs.verify_autobahn(host, 0, dict(cfg, use_fast_path=False), protocol, "autobahn-node")
        ledger = {"native_evidence": {"sha256": row["journal_sha256"]},
                  "native_receipt": {"output_count": 1, "output_sha256": "a"*64}}
        archives = {0: SimpleNamespace(ledgers={0: ledger})}
        result = {"hosts": {0: {"result": {"native_output": row}}}}
        proofs.reconcile(self.output, protocol, cfg, archives, result)
        ledger["native_receipt"]["output_sha256"] = "b"*64
        with self.assertRaisesRegex(ValueError, "proof differs"):
            proofs.reconcile(self.output, protocol, cfg, archives, result)
        (host / "ledger.json").write_text("changed")
        with self.assertRaisesRegex(ValueError, "verified journal"):
            proofs.reconcile(self.output, protocol, cfg, archives, result)


if __name__ == "__main__":
    unittest.main()

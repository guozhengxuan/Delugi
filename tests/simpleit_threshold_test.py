"""The authenticated Mempool arm must fail closed on missing keys, proofs or operations."""
import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_unified_native as build
import run_simpleit_local as runner
from baselines import autobahn_threshold as backend


class SimpleITThreshold(unittest.TestCase):
    def test_overlay_is_applied_to_verified_sources_and_fixed_by_hash(self):
        package = ROOT / "core/simple-it"
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "materialized"
            subprocess.run([sys.executable, "-B", package / "evidence/materialize.py",
                            "--source", package / "mempool", "--variant", "simpleit-mempool",
                            "--output", out], capture_output=True, check=True)
            native = out / "workspace"
            original = native / "primary/src/messages.rs"
            before = original.read_bytes()
            original.write_bytes(before + b"// unverified\n")
            with self.assertRaisesRegex(ValueError, "inputs"):
                build.simpleit_threshold(package, native)
            original.write_bytes(before)
            copy = Path(temp) / "package"
            shutil.copytree(package / "threshold", copy / "threshold")
            with (copy / "threshold/auth.rs").open("ab") as stream:
                stream.write(b"// unverified\n")
            with self.assertRaisesRegex(ValueError, "inventory"):
                build.simpleit_threshold(copy, native)
            build.simpleit_threshold(package, native)
            self.assertTrue((native / "primary/src/auth.rs").is_file())
            with self.assertRaisesRegex(ValueError, "inputs"):
                build.simpleit_threshold(package, native)

    def test_repair_header_admission_and_proposer_rules_are_shared(self):
        package = ROOT / "core/simple-it"
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "source"
            subprocess.run([sys.executable, "-B", package / "evidence/materialize.py",
                            "--source", package / "mempool", "--variant", "simpleit-mempool",
                            "--output", out], capture_output=True, check=True)
            native = out / "workspace"
            primary = native / "primary/src"
            shared = ("mempool_ingress", "committer", "header_waiter", "synchronizer",
                      "mempool_repair_tests", "proposer")
            standalone = {name: (primary / f"{name}.rs").read_bytes() for name in shared}
            self.assertNotIn(b"bls::", b"".join(standalone.values()))
            build.simpleit_threshold(package, native)
            for name, source in standalone.items():
                with self.subTest(module=name):
                    self.assertEqual((primary / f"{name}.rs").read_bytes(), source)

    def test_dispersed_cannot_be_labelled_as_the_threshold_mempool(self):
        with self.assertRaisesRegex(ValueError, "Mempool"):
            runner.prepare(None, "simpleit-dispersed", ".", threshold_signatures=True)
        with self.assertRaisesRegex(ValueError, "lanes-only"):
            runner.prepare(None, "simpleit-mempool", ".", threshold_lanes_only=True)

    def test_all_operations_are_required_on_both_lane_and_ordering_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            public = folder / backend.PUBLIC
            public.write_bytes(b"public fixture")
            key_hash = hashlib.sha256(public.read_bytes()).hexdigest()
            run = {"case": "healthy", "nodes": 4, "threshold_public_sha256": key_hash}
            members = [base64.b64encode(bytes([i]) * 32).decode() for i in range(4)]

            def write(omit=None, lanes_only=False):
                for i, member in enumerate(members):
                    path = folder / f"threshold-{i}" / backend.METRICS
                    path.parent.mkdir(exist_ok=True)
                    phases = {phase: {op: int((phase, op) != omit and phase != "fast"
                                              and not (lanes_only and phase == "confirm"))
                                      for op in backend.OPS} for phase in backend.PHASES}
                    path.write_text(json.dumps({"signer": backend.authority(member),
                                               "public_sha256": key_hash, "phases": phases,
                                               "schema": "autobahn-threshold-v1"}))

            write()
            evidence = runner.threshold_metrics(folder, run, members)
            self.assertEqual(evidence["totals"], dict.fromkeys(backend.OPS, 12))
            lanes = dict(run, threshold_lanes_only=True)
            with self.assertRaisesRegex(ValueError, "unexpected DECIDE"):
                runner.threshold_metrics(folder, lanes, members)
            write(lanes_only=True)
            evidence = runner.threshold_metrics(folder, lanes, members)
            self.assertEqual(evidence["totals"], dict.fromkeys(backend.OPS, 8))
            rows = evidence["by_replica"]
            self.assertEqual(runner.summarize_threshold(rows, lanes), evidence)
            remote = {i: row for i, row in rows.items() if i != "1"}
            recovery = dict(lanes, case="silent-first-leader")
            self.assertEqual(runner.summarize_threshold(remote, recovery)["totals"], dict.fromkeys(backend.OPS, 6))
            self.assertEqual(runner.summarize_threshold(rows, recovery), evidence)
            with self.assertRaisesRegex(ValueError, "validator"):
                runner.summarize_threshold(remote, lanes)
            with self.assertRaisesRegex(ValueError, "validator"):
                runner.summarize_threshold({i: row for i, row in rows.items() if i != "0"}, recovery)
            with self.assertRaisesRegex(ValueError, "confirm"):
                runner.threshold_metrics(folder, run, members)
            for phase in ("availability", "prepare"):
                for op in backend.OPS:
                    write((phase, op), lanes_only=True)
                    with self.assertRaisesRegex(ValueError, phase + " " + op):
                        runner.threshold_metrics(folder, lanes, members)
            for phase in ("availability", "prepare", "confirm"):
                for op in backend.OPS:
                    write((phase, op))
                    with self.assertRaisesRegex(ValueError, phase + " " + op):
                        runner.threshold_metrics(folder, run, members)
            write()
            with self.assertRaisesRegex(ValueError, "validator"):
                runner.threshold_metrics(folder, run, members[::-1])
            public.write_bytes(b"swapped")
            with self.assertRaisesRegex(ValueError, "commitments"):
                runner.threshold_metrics(folder, run, members)


if __name__ == "__main__":
    unittest.main()

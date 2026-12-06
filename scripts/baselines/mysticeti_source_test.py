"""Regression tests for source-bound Mysticeti-C selection and native parameter output."""
import tempfile
import unittest
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import mysticeti
import build_mysticeti_counterpart


class IntegratedRuntimeTests(unittest.TestCase):
    def test_unified_receipt_requires_native_code_for_each_executable(self):
        m = build_mysticeti_counterpart
        roles = {role: Path(binary) for role, binary in zip(("node", "cli", "replay"), m.BINARIES)}
        compiled = {binary: list(paths) for binary, paths in m.REQUIRED_INPUTS.items()}
        record = {"format": m.UNIFIED_FORMAT, "status": "built", "compiled_repo_inputs": compiled,
                  "sources": {path: "" for paths in compiled.values() for path in paths},
                  "rustc": "rustc 1.92.0 (test)\nrelease: 1.92.0\ncommit-hash: " + "1" * 40}
        with patch.object(m, "verify_receipt", return_value=(roles, record)):
            self.assertEqual(m.verify("unified-build.json"), (roles, record))
            compiled["mysticeti-c-native"].remove("core/mysticeti/crates/mysticeti-core/src/validator.rs")
            with self.assertRaisesRegex(ValueError, "compiled native implementation inputs"):
                m.verify("unified-build.json")

    def test_per_replica_config_selects_each_independent_native_ingress(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            clients = [root / f"client-{i}.yaml" for i in range(4)]
            path = mysticeti.write_source_process_config(root, root/"genesis", clients)
            config = json.loads(path.read_text())
            self.assertEqual(config["protocol"], "mysticeti-c")
            self.assertIs(config["benchmark_process"], True)
            self.assertEqual(config["client_parameter_paths"], list(map(str, clients)))
            self.assertEqual(config["private_config_paths"][3], str(root/"genesis/private-config-3.yaml"))

    def test_source_receipt_failure_cannot_fall_back_to_external_binary(self):
        with tempfile.TemporaryDirectory() as scratch:
            directory = Path(scratch)
            receipt = directory / "invalid.json"
            receipt.write_text("{}")
            args = SimpleNamespace(source_build_receipt=receipt, build=False, build_only=False)
            with patch.object(mysticeti, "build") as legacy:
                with self.assertRaisesRegex(ValueError, "receipt/profile mismatch"):
                    mysticeti.select_runtime(args, directory, {})
                legacy.assert_not_called()

    def test_native_config_selects_the_reference_transport_and_wave(self):
        legacy = mysticeti.node_parameters_text(370)
        integrated = mysticeti.node_parameters_text(370, in_tree=True)
        self.assertTrue(integrated.startswith(legacy))
        self.assertIn("nanos: 370000000", integrated)
        self.assertIn("number_of_leaders: 2", integrated)
        self.assertIn("preserve_upstream_fixed_wave_length: true", integrated)
        self.assertIn("port_mode: native_port10x", integrated)
        self.assertIn("enable_synchronizer: false", integrated)
        self.assertIn("wal_fsync: false", integrated)

    def test_nondefault_raw_synchronizer_flag_is_explicit_for_both_native_implementations(self):
        for integrated in (False, True):
            params = mysticeti.node_parameters_text(100, in_tree=integrated, native_synchronizer_setting=True)
            self.assertIn("enable_synchronizer: true", params)
            self.assertNotIn("enable_synchronizer: false", params)

    def test_incomplete_local_source_inventory_invalidates_receipt(self):
        with patch.object(build_mysticeti_counterpart,"source_files",return_value={"expected.rs":Path("expected.rs")}), \
             patch.object(build_mysticeti_counterpart,"verify_receipt",return_value=({},{"sources":{"other.rs":{}}})):
            with self.assertRaisesRegex(ValueError,"complete in-tree source"):
                build_mysticeti_counterpart.verify("receipt.json")

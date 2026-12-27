"""Local port fingerprints and workspace selection, independent of an upstream checkout."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import audit_mysticeti_source as audit


class MysticetiPort(unittest.TestCase):
    def test_track_port_and_historical_instrumentation_separately(self):
        port = audit.ROOT / "core/mysticeti"
        provenance = json.loads((port / "PROVENANCE.json").read_bytes())
        upstream = provenance["upstream"]
        self.assertEqual(upstream["commit"], audit.PIN)
        self.assertEqual(audit.sha((audit.ROOT / upstream["baseline_patch"]).read_bytes()),
                         upstream["baseline_patch_sha256"])
        self.assertEqual(audit.port_lock(port),
                         ("../../Cargo.lock", audit.sha((audit.ROOT / "Cargo.lock").read_bytes())))
        tracked = {r["file"]: r["port_sha256"] for r in provenance["tracked_adaptations"]
                   if "port_sha256" in r}
        self.assertIn("crates/mysticeti-core/src/transactions_generator.rs", tracked)
        self.assertIn("crates/mysticeti-core/src/wal.rs", tracked)
        for name, expected in tracked.items():
            self.assertEqual(audit.sha((port / name).read_bytes()), expected, name)

    def test_standalone_lock_and_missing_lock(self):
        with tempfile.TemporaryDirectory() as scratch:
            port = Path(scratch) / "core/mysticeti"
            port.mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "workspace lock"):
                audit.port_lock(port)
            (port / "Cargo.lock").write_bytes(b"historical")
            self.assertEqual(audit.port_lock(port), ("Cargo.lock", audit.sha(b"historical")))

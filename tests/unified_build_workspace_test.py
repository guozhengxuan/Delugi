"""Regression checks for the single reusable external native source workspace."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_unified_native as build


class UnifiedWorkspaceTest(unittest.TestCase):
    def test_release_wrapping_is_scoped_to_upstream_autobahn_primary_packages(self):
        self.assertEqual(build.DEV_PACKAGE_PROFILES, {
            "autobahn-primary": {"overflow-checks": False},
            "autobahn-blips-primary": {"overflow-checks": False},
        })

    def test_source_edits_reverts_and_interrupted_swap_reuse_one_path(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "checkout"
            work = Path(temp) / "work"
            work.mkdir()
            author = root / "core/autobahn/PROFILES.json"
            author.parent.mkdir(parents=True)
            author.write_text(json.dumps({"profiles": {
                name: {"base_files_before_port_overlays": {}, "recovery_overlays_sha256": {}}
                for name in ("normal", "blips")
            }}))
            source = root / "core/simple-it/input.rs"
            source.parent.mkdir(parents=True)
            source.write_text("// initial\n")

            def create_materialization(argv, **_):
                dest = Path(argv[argv.index("--output") + 1])
                (dest / "workspace").mkdir(parents=True)

            def prepare():
                sources = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                           for p in (author, source)}
                return build.prepare(work, work / "upstream", root, sources)[0]

            with patch.object(build, "ROOT", root), patch.object(build, "configure"), \
                    patch.object(build.subprocess, "run", side_effect=create_materialization):
                workspace = prepare()
                fixed = workspace / author.relative_to(root)
                initial_mtime = fixed.stat().st_mtime_ns
                self.assertEqual(prepare(), workspace)
                for content in ("// edited\n", "// initial\n"):
                    source.write_text(content)
                    os.utime(source, ns=(1000000, 1000000))
                    self.assertEqual(prepare(), workspace)
                    projected = workspace / source.relative_to(root)
                    self.assertEqual(projected.read_text(), content)
                    self.assertGreater(projected.stat().st_mtime_ns, source.stat().st_mtime_ns)
                    self.assertEqual(fixed.stat().st_mtime_ns, initial_mtime)
                    self.assertEqual(sorted(p.name for p in work.iterdir()), ["prepared"])
                (work / "prepared").rename(work / "prepared.previous")
                self.assertEqual(prepare(), workspace)
                fixed.write_text("changed outside the generator")
                with self.assertRaisesRegex(ValueError, "unverified generated build workspace"):
                    prepare()
                self.assertEqual(fixed.read_text(), "changed outside the generator")


if __name__ == "__main__":
    unittest.main()

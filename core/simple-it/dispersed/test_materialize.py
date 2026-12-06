"""Run against local --pinned Git objects; no protocol process is started."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from materialize import HERE, materialize


class DispersedSourceTests(unittest.TestCase):
    def setUp(self):
        root = Path(os.environ.get("DELUGI_INPUTS_ROOT", HERE.parents[2]))
        self.git = Path(os.environ.get("SIMPLEIT_GIT_CHECKOUT", root / "benchmarks/baselines/simpleit-dispersed"))
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manifest = json.loads((HERE / "sources.json").read_bytes())
        for key in ("evaluation_patch", "dependency_lock"):
            rel = self.manifest[key]
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / rel, self.root / rel)
        self.output = self.root / "generated"

    def test_pinned_source_and_output_ownership(self):
        workspace = materialize(self.git, self.root, self.output)
        actual = {p.relative_to(workspace).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in workspace.rglob("*") if p.is_file()}
        self.assertEqual(actual, self.manifest["tree_files_sha256"])
        with self.assertRaises(FileExistsError):
            materialize(self.git, self.root, self.output)
        self.assertTrue((workspace / "primary/src/core.rs").is_file())

    def test_changed_build_inputs_fail_before_publication(self):
        for key in ("evaluation_patch", "dependency_lock"):
            with self.subTest(key=key):
                path = self.root / self.manifest[key]
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                with self.assertRaisesRegex(ValueError, "differs from pinned input"):
                    materialize(self.git, self.root, self.output)
                self.assertFalse(self.output.exists())
                path.write_bytes(original)


if __name__ == "__main__":
    unittest.main()

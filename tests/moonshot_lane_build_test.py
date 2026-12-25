"""Exercise the opt-in Moonshot build projection without invoking Cargo."""
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_moonshot_counterpart as builder


class MoonshotLaneBuildTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name) / "workspace"
        self.inputs = {name: builder.ROOT / name for name in (
            "Cargo.toml", "Cargo.lock", "core/moonshot/Cargo.toml", "core/moonshot/src/lib.rs")}

    def test_feature_only_in_projection_and_sources_trace_to_checkout(self):
        with patch.object(builder.subprocess, "run") as metadata:
            inventory = builder.prepare_lanes(self.work, self.inputs, {})
        self.assertIn("--offline", metadata.call_args.args[0])
        self.assertEqual(metadata.call_args.kwargs["cwd"], self.work)
        manifest = "core/moonshot/Cargo.toml"
        self.assertNotIn("simpleit-lanes", tomllib.loads(self.inputs[manifest].read_text()).get("features", {}))
        projected = tomllib.loads((self.work / manifest).read_text())
        self.assertEqual(projected["features"]["simpleit-lanes"], ["dep:bls"])
        dep = projected["dependencies"]["bls"]
        crypto = (self.work / manifest).parent / dep["path"] / "Cargo.toml"
        self.assertEqual(dep["package"], tomllib.loads(crypto.read_text())["package"]["name"])
        for name in ("core/moonshot/src/lib.rs", "core/autobahn/threshold.rs", builder.CRYPTO + "/src/lib.rs"):
            self.assertEqual((self.work / name).resolve(strict=True), self.inputs[name])
            self.assertEqual(inventory[name], builder.digest(self.inputs[name]))
        self.assertEqual(inventory["Cargo.lock"], builder.digest(self.inputs[builder.NATIVE_LOCK]))

    def test_reject_unpinned_dependency(self):
        def drift(*args, **kwargs):
            lock = kwargs["cwd"] / "Cargo.lock"
            with lock.open("a") as stream:
                stream.write('\n[[package]]\nname = "unapproved"\nversion = "1"\nsource = "git+unknown"\n')

        with patch.object(builder.subprocess, "run", side_effect=drift):
            with self.assertRaisesRegex(ValueError, "unified pins"):
                builder.prepare_lanes(self.work, self.inputs, {})

    def test_test_switch_requires_feature(self):
        with self.assertRaisesRegex(ValueError, "requires --simpleit-lanes"):
            builder.build(self.work, test_lanes=True)


if __name__ == "__main__":
    unittest.main()

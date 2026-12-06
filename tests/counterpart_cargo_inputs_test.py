import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import counterpart_artifacts as artifacts


class CargoInputsTest(unittest.TestCase):
    def test_workspace_lock_reachable_sources_and_embedded_file(self):
        with tempfile.TemporaryDirectory(prefix="counterpart inputs ") as temp:
            root = Path(temp).resolve()
            (root / "Cargo.toml").write_text(
                '[workspace]\nresolver="2"\nmembers=["cli","support","dev-only","unrelated"]\n')
            for name in ("cli", "support", "dev-only", "unrelated"):
                path = root / name
                (path / "src").mkdir(parents=True)
                (path / "Cargo.toml").write_text(f'[package]\nname="{name}"\nversion="0.1.0"\nedition="2021"\n')
                if name != "cli":
                    (path / "src/lib.rs").write_text("pub const X: u8 = 1;\n")
            cli = root / "cli"
            with (cli / "Cargo.toml").open("a") as f:
                f.write('[dependencies]\nsupport={path="../support"}\n[dev-dependencies]\ndev-only={path="../dev-only"}\n')
            resource = cli / "payload.txt"
            resource.write_text("hello")
            (cli / "src/main.rs").write_text('fn main(){println!("{} {}", support::X, include_str!("../payload.txt"));}\n')
            target = root / "target"
            env = dict(os.environ, CARGO_TARGET_DIR=str(target))
            subprocess.run(["cargo", "+stable", "generate-lockfile", "--offline"], cwd=root, env=env, check=True)
            with patch.object(artifacts, "ROOT", root):
                files = artifacts.cargo_package_inputs(cli, ["cli"], embedded=[resource])
                self.assertEqual(set(files), {"Cargo.toml", "Cargo.lock", "cli/Cargo.toml", "cli/src/main.rs",
                                              "cli/payload.txt", "support/Cargo.toml", "support/src/lib.rs"})
                subprocess.run(["cargo", "+stable", "build", "-p", "cli", "--offline", "--locked"],
                               cwd=root, env=env, check=True, capture_output=True)
                binary = target / "debug/cli"
                artifacts.check_compiler_inputs([binary], files)
                del files["cli/payload.txt"]
                with self.assertRaisesRegex(ValueError, "compiled local input missing"):
                    artifacts.check_compiler_inputs([binary], files)

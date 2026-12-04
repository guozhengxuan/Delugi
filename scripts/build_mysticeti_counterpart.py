#!/usr/bin/env python3
"""Build the integrated Mysticeti-C native runtime, lifecycle CLI and replay with locked Rust 1.78."""
import argparse
import os
from pathlib import Path
import tempfile

from counterpart_artifacts import ROOT, build_bundle, verify_receipt

PROFILE = "mysticeti-c"
TOOLCHAIN = "+1.78.0"
PACKAGE = ROOT / "src/mysticeti"


def source_files():
    files = [Path(__file__), ROOT / "scripts/counterpart_artifacts.py"]
    files.extend(ROOT / entry for entry in (
        "core-api/Cargo.toml", "core-api/src/lib.rs", "node/Cargo.toml", "node/src/lib.rs",
    ))
    for base, folders, names in os.walk(PACKAGE):
        folders[:] = [s for s in folders if s not in {"target", ".git", "__pycache__"}]
        for name in names:
            if not name.startswith(".") or name == ".cargo-checksum.json":
                files.append(Path(base) / name)
    return {path.relative_to(ROOT).as_posix(): path for path in files}


def verify(path):
    artifacts, record = verify_receipt(path, PROFILE)
    if set(record["sources"]) != set(source_files()):
        raise ValueError("Mysticeti build receipt does not cover the complete in-tree source")
    for command in record["commands"]:
        if "--locked" not in command["argv"] or "--offline" not in command["argv"]:
            raise ValueError("expected a locked offline Mysticeti-C build")
        if not command["rustc"].startswith("rustc 1.78.0 "):
            raise ValueError("expected Mysticeti-C built with Rust 1.78.0")
    return artifacts, record


def build(output, cargo_home=None, jobs=2):
    if jobs < 1:
        raise ValueError("--jobs must be positive")
    env = {"CARGO_PROFILE_RELEASE_DEBUG": "0", "CARGO_PROFILE_RELEASE_STRIP": "symbols"}
    if cargo_home:
        env["CARGO_HOME"] = str(Path(cargo_home).resolve(strict=True))
    sources = source_files()
    with tempfile.TemporaryDirectory(prefix="delugi-mysticeti-build-") as scratch:
        target = Path(scratch)
        command = ["cargo", TOOLCHAIN, "build", "--release", "--offline", "--locked",
                   "--jobs", str(jobs), "--target-dir", str(target), "--package", "delugi-mysticeti",
                   "--bin", "mysticeti-c-native", "--bin", "mysticeti-node", "--bin", "mysticeti-replay"]
        release = target / "release"
        products = {"node": (release/"mysticeti-c-native", PROFILE+"-native"),
                    "cli": (release/"mysticeti-node", "mysticeti-node"),
                    "replay": (release/"mysticeti-replay", "mysticeti-replay")}
        return build_bundle(PROFILE, output, sources, [(PACKAGE, command, env)], products)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=[PROFILE], default=PROFILE)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cargo-home", type=Path, help="locally populated Rust 1.78 dependency cache")
    parser.add_argument("--jobs", type=int, default=2)
    options = parser.parse_args()
    build(options.output, options.cargo_home, options.jobs)

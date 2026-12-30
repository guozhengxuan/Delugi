#!/usr/bin/env python3
"""Build the native Mysticeti-C runtime, CLI and replay against the shared workspace lock."""
import argparse
import os
import re
import subprocess
from pathlib import Path
import tempfile

from counterpart_artifacts import ROOT, UNIFIED_FORMAT, build_bundle, cargo_package_inputs, verify_receipt

PROFILE = "mysticeti-c"
TOOLCHAIN = "+stable"
PACKAGE = ROOT / "core/mysticeti"
BINARIES = ("mysticeti-c-native", "mysticeti-node", "mysticeti-replay")
LEGACY_LOCK = "src/mysticeti/Cargo.lock"
NATIVE = "core/mysticeti/crates/mysticeti-core/src/"
REQUIRED_INPUTS = {
    "mysticeti-c-native": [NATIVE + "core.rs", NATIVE + "validator.rs", "core/mysticeti/src/bin/mysticeti_native.rs"],
    "mysticeti-node": ["core/mysticeti/src/process.rs", "core/mysticeti/src/bin/mysticeti_node.rs"],
    "mysticeti-replay": ["core/mysticeti/src/wal_replay.rs", "core/mysticeti/src/bin/mysticeti_replay.rs"],
}


def source_files(root=ROOT, *, legacy=False):
    root = Path(root).resolve(strict=True)
    package = root / ("src/mysticeti" if legacy else "core/mysticeti")
    api = root / ("core-api" if legacy else "core/api")
    files = [root / "scripts/build_mysticeti_counterpart.py", root / "scripts/counterpart_artifacts.py",
             api / "Cargo.toml", root / "node/Cargo.toml"]
    if legacy:
        files.extend((api / "src/lib.rs", root / "node/src/lib.rs"))
    else:
        # Mysticeti's local loopback observer shares the std-only schedule via #[path].
        files.extend((root / "Cargo.toml", root / "Cargo.lock", root / "shared/network/src/omission.rs"))
        for directory in (api, root / "node"):
            files.extend((directory / "src").rglob("*.rs"))
        for parent in (package, *package.parents):
            if not parent.is_relative_to(root):
                break
            files.extend(p for p in (parent / ".cargo/config", parent / ".cargo/config.toml") if p.is_file())
    for base, folders, names in os.walk(package):
        folders[:] = [s for s in folders if s not in {"target", ".git", "__pycache__"}]
        for name in names:
            path = Path(base) / name
            if (not name.startswith(".") or name == ".cargo-checksum.json") and (legacy or path != package / "Cargo.lock"):
                files.append(path)
    return {path.relative_to(root).as_posix(): path for path in files}


def unified_toolchain(version):
    fields = dict(line.split(": ", 1) for line in version.splitlines() if ": " in line)
    release = fields.get("release", "")
    return (bool(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", release))
            and version.startswith(f"rustc {release} ")
            and re.fullmatch(r"[0-9a-f]{40}", fields.get("commit-hash", "")) is not None)


def verify_compiled_inputs(record):
    field = "compiled_repo_inputs" if record.get("format") == UNIFIED_FORMAT else "cargo_local_inputs"
    for binary, required in REQUIRED_INPUTS.items():
        inputs = set(record.get(field, {}).get(binary, []))
        if not set(required) <= inputs or not inputs <= set(record["sources"]):
            raise ValueError(f"{binary} lacks its compiled native implementation inputs")


def verify(path, *, source_root=None):
    root = ROOT if source_root is None else Path(source_root).resolve(strict=True)
    artifacts, record = verify_receipt(path, PROFILE, source_root=root)
    if record.get("format") == UNIFIED_FORMAT:
        if not unified_toolchain(record.get("rustc", "")):
            raise ValueError("unified Mysticeti-C receipt lacks the exact stable compiler identity")
        expected = {role: name for role, name in zip(("node", "cli", "replay"), BINARIES)}
        if {role: binary.name for role, binary in artifacts.items()} != expected:
            raise ValueError("unexpected Mysticeti-C unified executable names")
        verify_compiled_inputs(record)
        return artifacts, record
    legacy = LEGACY_LOCK in record["sources"]
    if set(record["sources"]) != set(source_files(root, legacy=legacy)):
        raise ValueError("Mysticeti build receipt does not cover the complete in-tree source")
    if len(record["commands"]) != 1 or set(artifacts) != {"cli", "node", "replay"}:
        raise ValueError("expected Mysticeti-C CLI, native validator and replay from one build")
    command = record["commands"][0]
    if "--locked" not in command["argv"] or "--offline" not in command["argv"]:
        raise ValueError("expected a locked offline Mysticeti-C build")
    if legacy:
        if not command["rustc"].startswith("rustc 1.78.0 "):
            raise ValueError("expected historical Mysticeti-C built with Rust 1.78.0")
    else:
        if command["argv"][:2] != ["cargo", TOOLCHAIN] or not unified_toolchain(command["rustc"]):
            raise ValueError("expected exact stable Rust release and compiler identity for the workspace build")
        verify_compiled_inputs(record)
    return artifacts, record


def build(output, cargo_home=None, jobs=2):
    if jobs < 1:
        raise ValueError("--jobs must be positive")
    env = {"CARGO_PROFILE_RELEASE_DEBUG": "0", "CARGO_PROFILE_RELEASE_STRIP": "symbols"}
    if cargo_home:
        env["CARGO_HOME"] = str(Path(cargo_home).resolve(strict=True))
    compiler = subprocess.check_output(["rustc", TOOLCHAIN, "-vV"], text=True)
    if not unified_toolchain(compiler):
        raise ValueError("expected complete stable Rust version and compiler identity")
    sources = source_files()
    resolved = cargo_package_inputs(PACKAGE, BINARIES, embedded=[PACKAGE / "PROVENANCE.json"], env=env)
    if not resolved.keys() <= sources.keys():
        raise ValueError(f"unrecorded native Cargo inputs: {sorted(resolved.keys() - sources.keys())}")
    with tempfile.TemporaryDirectory(prefix="delugi-mysticeti-build-") as scratch:
        target = Path(scratch)
        command = ["cargo", TOOLCHAIN, "build", "--release", "--offline", "--locked",
                   "--jobs", str(jobs), "--target-dir", str(target), "--package", "delugi-mysticeti",
                   "--bin", "mysticeti-c-native", "--bin", "mysticeti-node", "--bin", "mysticeti-replay"]
        release = target / "release"
        products = {"node": (release/"mysticeti-c-native", PROFILE+"-native"),
                    "cli": (release/"mysticeti-node", "mysticeti-node"),
                    "replay": (release/"mysticeti-replay", "mysticeti-replay")}
        return build_bundle(PROFILE, output, sources, [(PACKAGE, command, env)], products,
                            cargo_binaries=[release / name for name in BINARIES], required_cargo_inputs=REQUIRED_INPUTS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=[PROFILE], default=PROFILE)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cargo-home", type=Path, help="locally populated unified Cargo cache")
    parser.add_argument("--jobs", type=int, default=2)
    options = parser.parse_args()
    build(options.output, options.cargo_home, options.jobs)

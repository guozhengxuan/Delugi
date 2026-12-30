#!/usr/bin/env python3
"""Build the local 20-replica node and digest verifier from the unified lock.

Use a separate external --work-dir. The diagnostic receipt is deliberately
distinct from a qualified all-protocol build. Offline unless --online is set.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
import build_unified_native as unified


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--work-dir", type=Path, required=True)
    cli.add_argument("--raptr-repo", type=Path, default=os.environ.get("DELUGI_RAPTR_REPO"))
    cli.add_argument("--simpleit-dispersed-repo", type=Path,
                     default=os.environ.get("DELUGI_SIMPLEIT_DISPERSED_REPO"))
    cli.add_argument("--cargo-home", type=Path)
    cli.add_argument("--toolchain")
    cli.add_argument("--jobs", type=int, default=2)
    cli.add_argument("--release", action="store_true")
    cli.add_argument("--online", action="store_true")
    cli.add_argument("--inline-bls", action="store_true",
                     help="Run the same BLS checks on the calling thread on a shared host")
    cli.add_argument("--test", action="store_true", help="Also run the native node library tests")
    cli.set_defaults(prepare_only=True, target_dir=None)
    args = cli.parse_args()
    unified.run(args)
    work = args.work_dir.resolve()
    target = work / "target"
    prepared = work / "prepared"
    workspace = prepared / "workspace"
    toolchain = "+" + unified.toolchain_name(args.toolchain)
    env = unified.cargo_env(args.cargo_home.resolve() if args.cargo_home else None, not args.online)
    flags = ["--locked", "--jobs", str(args.jobs), "--target-dir", str(target),
             "-p", "raptr-shared-node"]
    if args.inline_bls:
        flags.extend(["--features", "local-inline-bls"])
    if args.release:
        flags.append("--release")
    if not args.online:
        flags.append("--offline")
    output = target / ("release" if args.release else "debug")
    receipt = output / "raptr-local-figure4.json"
    node = "raptr-shared-node"
    verifier = "raptr-local-figure4-verify"
    with unified.build_lock(work / ".source.lock"), unified.build_lock(target / ".unified.lock"):
        if output.is_symlink() or receipt.is_symlink() or (output / "unified-build.json").exists():
            raise ValueError("use a dedicated local Figure 4 work directory")
        sources = unified.inputs()
        snapshot = unified.read_preparation(prepared)
        expected = hashlib.sha256(json.dumps([sources, unified.NATIVE], sort_keys=True).encode()).hexdigest()
        if snapshot["input_key"] != expected:
            raise ValueError("prepared and current inputs differ")
        command = ["cargo", toolchain, "build", *flags, "--bin", node, "--bin", verifier]
        subprocess.run(command, cwd=workspace, env=env, check=True)
        if args.test:
            subprocess.run(["cargo", toolchain, "test", *flags, "--lib"],
                           cwd=workspace, env=env, check=True)
        if unified.read_preparation(prepared) != snapshot or unified.inputs() != sources:
            raise ValueError("build inputs changed during compilation")
        compiler = subprocess.check_output(["rustc", toolchain, "-vV"], env=env, text=True)
        unified.write_json(receipt, {
            "format": "raptr-local-figure4-v1", "sha256": unified.sha(output / node),
            "verifier_sha256": unified.sha(output / verifier), "command": command,
            "compiler": compiler, "input_key": snapshot["input_key"],
            "preparation_sha256": unified.sha(prepared / "preparation.json"),
            "lock_sha256": unified.sha(workspace / "Cargo.lock"),
            "source_sha256": {k: v for k, v in snapshot["generated_files"].items()
                              if k.startswith(("core/raptr/node/src/", "shared/network/src/"))},
            "profile": "release" if args.release else "dev", "rustflags": env["RUSTFLAGS"],
            "builder_sha256": unified.sha(Path(__file__)), "library_tests": args.test,
        })
    print(output / node)


if __name__ == "__main__":
    main()

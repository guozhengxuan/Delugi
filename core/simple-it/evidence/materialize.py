#!/usr/bin/env python3
"""Publish exact build inputs for the witnessed native Simple-IT packages."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent


def verified_bytes(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"unexpected content for {path}")
    return data


def materialize(variant, source, output):
    source = source.resolve(strict=True)
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"output must be new: {output}")
    if output.resolve().is_relative_to(source):
        raise ValueError("build input destination must be outside the reference source")
    description = json.loads((HERE / "sources.json").read_bytes())["profiles"][variant]
    base = json.loads(verified_bytes(HERE.parent / description["base_index"],
                                     description["base_index_sha256"]))
    patch = verified_bytes(HERE / description["patch"], description["patch_sha256"])
    extra = verified_bytes(HERE / "native/decision_journal.rs", description["journal_module_sha256"])
    with tempfile.TemporaryDirectory(prefix=".simpleit-witness-", dir=output.parent) as scratch:
        workspace = Path(scratch) / "workspace"
        workspace.mkdir()
        for name, digest in base["tree_files_sha256"].items():
            path = workspace / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(verified_bytes(source / name, digest))
        env = {k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
        env["GIT_CEILING_DIRECTORIES"] = scratch
        subprocess.run(["git", "apply", "--no-index", "--whitespace=nowarn", "-"],
                       input=patch, cwd=workspace, env=env, check=True)
        (workspace / "primary/src/decision_journal.rs").write_bytes(extra)
        if variant == "simpleit-mempool":
            for filename in ("mempool_eligibility.rs", "mempool_ingress.rs", "mempool_repair_tests.rs"):
                module = "primary/src/" + filename
                (workspace / module).write_bytes(verified_bytes(
                    HERE / "native" / filename, description["tree_files_sha256"][module]))
        actual = {p.relative_to(workspace).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in workspace.rglob("*") if p.is_file()}
        if actual != description["tree_files_sha256"]:
            raise ValueError("witness-enabled source closure differs from pinned inventory")
        output.mkdir()
        try:
            workspace.rename(output / "workspace")
        except OSError:
            output.rmdir()
            raise
    return output / "workspace"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", required=True, choices=["simpleit-mempool","simpleit-dispersed"])
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    print(materialize(args.variant, args.source, args.output.absolute()))


if __name__ == "__main__":
    main()

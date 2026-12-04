#!/usr/bin/env python3
"""Extract the pinned Dispersed Simple-IT Rust workspace from local Git objects."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
MEMBERS = ("primary", "node", "store", "crypto", "network", "config", "consensus")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def materialize(checkout, inputs_root, output):
    manifest = json.loads((HERE / "sources.json").read_bytes())
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="file", GIT_NO_REPLACE_OBJECTS="1")

    def git(*args):
        return subprocess.check_output(["git", "-C", checkout, *args], env=env)

    commit = manifest["upstream_git_commit"]
    if git("rev-parse", "--verify", commit + "^{tree}").decode().strip() != manifest["upstream_git_tree"]:
        raise ValueError("unexpected Simple-IT Git tree")
    patch = (inputs_root / manifest["evaluation_patch"]).read_bytes()
    lock = (inputs_root / manifest["dependency_lock"]).read_bytes()
    if sha256(patch) != manifest["evaluation_patch_sha256"] or sha256(lock) != manifest["dependency_lock_sha256"]:
        raise ValueError("evaluation patch or dependency lock differs from pinned input")
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"output must be new: {output}")

    with tempfile.TemporaryDirectory(prefix=".simpleit-source-", dir=output.parent) as scratch:
        workspace = Path(scratch) / "workspace"
        workspace.mkdir()
        listing = git("ls-tree", "-rz", commit, "--", "Cargo.toml", ".cargo/config.toml", *MEMBERS)
        for entry in listing.split(b"\0"):
            if not entry:
                continue
            metadata, name_bytes = entry.split(b"\t", 1)
            name = Path(os.fsdecode(name_bytes))
            if name.name != "Cargo.toml" and name.suffix != ".rs" and name.as_posix() != ".cargo/config.toml":
                continue
            mode, kind, blob = metadata.split()
            if (mode, kind) != (b"100644", b"blob") or name.is_absolute() or ".." in name.parts:
                raise ValueError(f"unexpected source entry: {name}")
            path = workspace / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(git("cat-file", "blob", os.fsdecode(blob)))
        # Stop parent repository discovery even when the caller materializes
        # underneath a Delugi worktree. No index is read or changed here.
        apply_env = dict(env, GIT_CEILING_DIRECTORIES=scratch)
        subprocess.run(["git", "apply", "--no-index", "--whitespace=nowarn", "-"],
                       input=patch, cwd=workspace, env=apply_env, check=True)
        (workspace / "Cargo.lock").write_bytes(lock)
        files = {p.relative_to(workspace).as_posix(): sha256(p.read_bytes())
                 for p in workspace.rglob("*") if p.is_file()}
        if files != manifest["tree_files_sha256"]:
            raise ValueError("prepared Simple-IT workspace differs from pinned source inventory")

        # Reserve the name even if two identical preparations race. Publish
        # the validated workspace in one rename on the same filesystem.
        output.mkdir()
        try:
            workspace.rename(output / "workspace")
        except OSError:
            output.rmdir()
            raise
    return output / "workspace"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, required=True,
                        help="local Git checkout containing the pinned author commit")
    parser.add_argument("--inputs-root", type=Path, default=HERE.parents[2],
                        help="Delugi checkout containing the tracked evaluation patch and lock")
    parser.add_argument("--output", type=Path, required=True,
                        help="new build-input directory (the workspace will be its workspace/ child)")
    args = parser.parse_args()
    print(materialize(args.checkout, args.inputs_root, args.output.absolute()))


if __name__ == "__main__":
    main()

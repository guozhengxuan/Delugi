"""Build the paper-derived Commit Moonshot validator and evidence replayer offline."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from counterpart_artifacts import ROOT, build_bundle


def build(output, cargo_home=None, jobs=2):
    if jobs < 1:
        raise ValueError("select at least one build job")
    package = ROOT / "src/moonshot"
    env = {"CARGO_NET_OFFLINE": "true", "CARGO_INCREMENTAL": "0"}
    if cargo_home is not None:
        env["CARGO_HOME"] = str(Path(cargo_home).resolve(strict=True))
    cargo = ["cargo", "+stable"]
    compiler = subprocess.check_output(["rustc", "+stable", "-vV"], text=True, cwd=package)
    host = next(line.removeprefix("host: ") for line in compiler.splitlines() if line.startswith("host: "))
    # Restrict metadata to the host just like the native build. On a platform
    # with a prepopulated offline cache, dependencies for other hosts may be absent.
    metadata_command = [*cargo, "metadata", "--offline", "--locked", "--filter-platform", host, "--format-version", "1"]
    metadata = json.loads(subprocess.check_output(metadata_command, cwd=package, env={**os.environ, **env}))
    local_manifests = [Path(p["manifest_path"]).resolve() for p in metadata["packages"] if p["source"] is None]
    current = next(p for p in metadata["packages"] if Path(p["manifest_path"]).resolve() == package / "Cargo.toml")
    bins = {target["name"] for target in current["targets"] if "bin" in target["kind"]}
    if not {"moonshot-node", "moonshot-replay"} <= bins:
        raise ValueError("the paper-derived package must provide the native validator and replay program")

    files = {Path(__file__).resolve(), ROOT / "scripts/counterpart_artifacts.py", package / "Cargo.lock"}
    for manifest in local_manifests:
        directory = manifest.parent
        if not directory.is_relative_to(ROOT) or directory == ROOT:
            raise ValueError(f"unexpected standalone source dependency: {directory}")
        paths = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", directory.relative_to(ROOT)],
            cwd=ROOT,
        ).decode().split("\0")
        files.update(ROOT / name for name in paths if name and (ROOT / name).is_file())
        if manifest not in files:
            raise ValueError(f"unrecorded Cargo manifest: {manifest}")
    inputs = {path.relative_to(ROOT).as_posix(): path for path in files}
    with tempfile.TemporaryDirectory(prefix="delugi-commit-moonshot-build-") as scratch:
        target = Path(scratch)
        command = [*cargo, "build", "--release", "--locked", "--offline", "--jobs", str(jobs),
                   "--target-dir", str(target), "-p", current["name"], "--bin", "moonshot-node", "--bin", "moonshot-replay"]
        # The CLI itself runs the validator. Both names preserve the bundle contract.
        node = target / "release/moonshot-node"
        products = {"node": (node, "commit-moonshot-native"), "cli": (node, "moonshot-node"),
                    "replay": (target / "release/moonshot-replay", "moonshot-replay")}
        return build_bundle("commit-moonshot", output, inputs, [(package, command, env)], products)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cargo-home", type=Path)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    build(args.output, args.cargo_home, args.jobs)

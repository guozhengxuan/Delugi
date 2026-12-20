"""Build the paper-derived Commit Moonshot validator and evidence replayer offline."""
import argparse
from pathlib import Path
import tempfile

from counterpart_artifacts import ROOT, build_bundle, cargo_package_inputs


def build(output, cargo_home=None, jobs=2):
    if jobs < 1:
        raise ValueError("select at least one build job")
    package = ROOT / "core/moonshot"
    env = {"CARGO_NET_OFFLINE": "true", "CARGO_INCREMENTAL": "0"}
    if cargo_home is not None:
        env["CARGO_HOME"] = str(Path(cargo_home).resolve(strict=True))
    cargo = ["cargo", "+stable"]
    bins = ("moonshot-node", "moonshot-replay")
    embedded = [package / "PROVENANCE.json", ROOT / "shared/metrics/src/role_timing.rs"]
    inputs = cargo_package_inputs(package, bins, embedded=embedded, env=env)
    for script in (Path(__file__).resolve(), ROOT / "scripts/counterpart_artifacts.py"):
        inputs[script.relative_to(ROOT).as_posix()] = script
    with tempfile.TemporaryDirectory(prefix="delugi-commit-moonshot-build-") as scratch:
        target = Path(scratch)
        command = [*cargo, "build", "--release", "--locked", "--offline", "--jobs", str(jobs),
                   "--target-dir", str(target), "-p", "delugi-moonshot", "--bin", "moonshot-node", "--bin", "moonshot-replay"]
        # The CLI itself runs the validator. Both names preserve the bundle contract.
        node = target / "release/moonshot-node"
        products = {"node": (node, "commit-moonshot-native"), "cli": (node, "moonshot-node"),
                    "replay": (target / "release/moonshot-replay", "moonshot-replay")}
        return build_bundle("commit-moonshot", output, inputs, [(package, command, env)], products,
                            cargo_binaries=[target / "release" / name for name in bins])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cargo-home", type=Path)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    build(args.output, args.cargo_home, args.jobs)

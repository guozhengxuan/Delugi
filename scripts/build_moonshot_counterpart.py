"""Build the paper-derived Commit Moonshot validator and evidence replayer offline."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

from counterpart_artifacts import ROOT, build_bundle, cargo_package_inputs, digest


CRYPTO = "core/autobahn/profiles/normal/crypto"
NATIVE_LOCK = "core/build/Cargo.lock"


def _external_pins(lockfile):
    packages = tomllib.loads(lockfile.read_text())["package"]
    return {(p["name"], p["version"], p["source"], p.get("checksum"))
            for p in packages if "source" in p}


def prepare_lanes(workspace, inputs, env):
    """Project the local crates needed by the hybrid from the unified dependency lock.

    The unprepared root workspace excludes the native Autobahn profiles. Add
    only their crypto package, under its normal unified name, in scratch space.
    Keep Rust inputs linked to the original files for dep-info verification.
    """
    members = ["node", "core/api", "shared/network", "core/moonshot", CRYPTO]
    for name in [NATIVE_LOCK, "core/autobahn/threshold.rs", CRYPTO + "/Cargo.toml"]:
        inputs[name] = ROOT / name
    for path in (ROOT / CRYPTO / "src").rglob("*.rs"):
        inputs[path.relative_to(ROOT).as_posix()] = path
    before = {name: digest(path) for name, path in inputs.items()}
    workspace.mkdir()
    root_deps = tomllib.loads(inputs["Cargo.toml"].read_text())["workspace"]["dependencies"]
    manifest = '[workspace]\nresolver = "2"\nmembers = ' + json.dumps(members) + '\n[workspace.dependencies]\n'
    (workspace / "Cargo.toml").write_text(manifest + "".join(
        f"{name} = {json.dumps(spec)}\n" for name, spec in root_deps.items() if isinstance(spec, str)))
    for name, path in inputs.items():
        if name in {"Cargo.toml", "Cargo.lock", NATIVE_LOCK} or name.startswith("scripts/"):
            continue
        dst = workspace / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        if name == "core/moonshot/Cargo.toml":
            dst.write_text(path.read_text() + '\n[features]\nsimpleit-lanes = ["dep:bls"]\n'
                           '[dependencies.bls]\npackage = "autobahn-crypto"\n'
                           'path = "../autobahn/profiles/normal/crypto"\noptional = true\n')
        elif name == CRYPTO + "/Cargo.toml":
            dst.write_text(path.read_text().replace('name = "crypto"', 'name = "autobahn-crypto"', 1))
        else:
            dst.symlink_to(path)
    lock = workspace / "Cargo.lock"
    lock.write_bytes(inputs[NATIVE_LOCK].read_bytes())
    # Cargo discards unrelated packages and adds the local dependency edge.
    # No registry version, checksum, Git source or revision may change.
    subprocess.run(["cargo", "+stable", "metadata", "--offline", "--format-version", "1",
                    "--features", "delugi-moonshot/simpleit-lanes"], cwd=workspace,
                   env=dict(os.environ, **env), stdout=subprocess.DEVNULL, check=True)
    if _external_pins(lock) - _external_pins(inputs[NATIVE_LOCK]):
        raise ValueError("Moonshot lane dependencies differ from the unified pins")
    if before != {name: digest(path) for name, path in inputs.items()}:
        raise ValueError("Moonshot lane inputs changed during preparation")
    return {p.relative_to(workspace).as_posix(): digest(p) for p in workspace.rglob("*") if p.is_file()}


def build(output, cargo_home=None, jobs=2, *, simpleit_lanes=False, test_lanes=False):
    if jobs < 1:
        raise ValueError("select at least one build job")
    if test_lanes and not simpleit_lanes:
        raise ValueError("--test-lanes requires --simpleit-lanes")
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
        options = ["--release", "--locked", "--offline", "--jobs", str(jobs),
                   "--target-dir", str(target), "-p", "delugi-moonshot"]
        trees, commands, required = [], [], {}
        if simpleit_lanes:
            workspace = target / "workspace"
            trees.append((workspace, prepare_lanes(workspace, inputs, env)))
            package = workspace / "core/moonshot"
            options.extend(["--features", "simpleit-lanes"])
            required["moonshot-node"] = ["core/moonshot/src/lane_auth.rs", "core/autobahn/threshold.rs",
                                         CRYPTO + "/src/lib.rs"]
            if test_lanes:
                commands.append((package, [*cargo, "test", *options, "--lib"], env))
        commands.append((package, [*cargo, "build", *options, "--bin", "moonshot-node", "--bin", "moonshot-replay"], env))
        # The CLI itself runs the validator. Both names preserve the bundle contract.
        node = target / "release/moonshot-node"
        products = {"node": (node, "commit-moonshot-native"), "cli": (node, "moonshot-node"),
                    "replay": (target / "release/moonshot-replay", "moonshot-replay")}
        return build_bundle("commit-moonshot", output, inputs, commands, products,
                            compiled_trees=trees, required_cargo_inputs=required,
                            cargo_binaries=[target / "release" / name for name in bins])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cargo-home", type=Path)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--simpleit-lanes", action="store_true", help="Include Simple-IT threshold lanes")
    parser.add_argument("--test-lanes", action="store_true", help="Run hybrid library tests before building")
    args = parser.parse_args()
    build(args.output, args.cargo_home, args.jobs, simpleit_lanes=args.simpleit_lanes, test_lanes=args.test_lanes)

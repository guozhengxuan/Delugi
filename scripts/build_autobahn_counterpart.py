"""Build native Autobahn and the common CLI from independent, source-bound local workspaces."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile

from counterpart_artifacts import ROOT, build_bundle, cargo_package_inputs, digest


def build(profile, output, cache=None, jobs=2):
    names = {"autobahn":"normal", "autobahn-blips":"blips"}
    if profile not in names or jobs < 1:
        raise ValueError("invalid Autobahn profile or job count")
    name = names[profile]
    package = ROOT / "core/autobahn"
    native = package / "profiles" / name
    identities = json.loads((package / "PROFILES.json").read_bytes())["profiles"][name]
    baseline = dict(identities["base_files_before_port_overlays"], **identities["recovery_overlays_sha256"])
    native_files = [native / file for file in baseline]
    # These three observation/build hooks predate the recovery overlay.
    # The native recovery changes above must match their reviewed hashes.
    overlay = {"node/Cargo.toml","primary/src/lib.rs","primary/src/committer.rs"}
    for file, expected in baseline.items():
        if file not in overlay and digest(native/file) != expected:
            raise ValueError(f"unreviewed change to native {name}/{file}")
    owned = [*native_files,package/"PROFILES.json",package/"verify_native.rs",package/"commit_evidence.rs",
             package/"first_view_timer.rs",package/"peer_backpressure_tests.rs",
             Path(__file__),ROOT/"scripts/counterpart_artifacts.py"]
    sources = {p.relative_to(ROOT).as_posix():p for p in owned}
    sources.update(cargo_package_inputs(package, ["autobahn-node"], embedded=[package / "src/verify_output.py"]))
    before = hashlib.sha256(json.dumps({k:digest(v) for k,v in sorted(sources.items())},
                                      sort_keys=True,separators=(",",":")).encode()).hexdigest()
    native_env = {}
    if cache is not None:
        native_env["CARGO_HOME"] = str(Path(cache).resolve(strict=True))
    if platform.system() == "Darwin":
        native_env["LIBCLANG_PATH"] = os.environ.get("LIBCLANG_PATH", "/opt/homebrew/opt/llvm@14/lib")
        sdk = Path(subprocess.check_output(["xcrun","--show-sdk-path"],text=True).strip())
        native_env["Z_LIB_DIR"] = os.environ.get("Z_LIB_DIR",str(sdk/"usr/lib"))
    # Never reuse Cargo fingerprints between the two same-named upstream workspaces.
    with tempfile.TemporaryDirectory(prefix=f"{profile}-{before[:12]}-") as temp:
        root = Path(temp)
        native_target, cli_target = root/"native",root/"cli"
        cargo = ["cargo","+stable","build","--offline","--locked","--release","--jobs",str(jobs)]
        commands = [(native,cargo+["--target-dir",str(native_target),"-p","node","--features","benchmark",
                                  "--bin","node","--bin","autobahn-verify"],native_env),
                    (package,cargo+["--target-dir",str(cli_target),"-p","autobahn-counterpart","--bin","autobahn-node"],None)]
        products = {"node":(native_target/"release/node",profile+"-native"),
                    "verifier":(native_target/"release/autobahn-verify",profile+"-verifier"),
                    "cli":(cli_target/"release/autobahn-node","autobahn-node")}
        return build_bundle(profile,output,sources,commands,products,
                            cargo_binaries=[cli_target/"release/autobahn-node"])


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profile",choices=("autobahn","autobahn-blips"),required=True)
    p.add_argument("--output",required=True,type=Path)
    p.add_argument("--cargo-home",type=Path)
    p.add_argument("--jobs",type=int,default=2)
    args = p.parse_args()
    build(args.profile,args.output,args.cargo_home,args.jobs)

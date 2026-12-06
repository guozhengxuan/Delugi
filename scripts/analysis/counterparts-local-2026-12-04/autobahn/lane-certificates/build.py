"""Build two socket-free native lane auditors in isolated temporary Cargo workspaces."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = next((p for p in HERE.parents if (p / "core/autobahn/PROFILES.json").is_file()), None)

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def build(checkout, output, name, cache, jobs):
    package = checkout / "core/autobahn"
    native = package / "profiles" / name
    pin = json.loads((package / "PROFILES.json").read_bytes())["profiles"][name]
    source_inputs = {str(p): sha(native / p) for p in sorted(pin["base_files_before_port_overlays"])}
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0")
    if cache:
        env["CARGO_HOME"] = str(cache.resolve(strict=True))
    if platform.system() == "Darwin":
        env.setdefault("LIBCLANG_PATH", "/opt/homebrew/opt/llvm@14/lib")
        sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
        env.setdefault("Z_LIB_DIR", str(Path(sdk) / "usr/lib"))
    with tempfile.TemporaryDirectory(prefix=f"autobahn-{name}-lane-audit-") as tmp:
        tmp = Path(tmp).resolve()
        if tmp == checkout or checkout in tmp.parents:
            raise ValueError("set TMPDIR outside the checkout for this standalone build")
        root = tmp / "workspace"
        copied = root / "profiles" / name
        for rel in source_inputs:
            dest = copied / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(native / rel, dest)
        for file in ("verify_native.rs", "commit_evidence.rs"):
            shutil.copy2(package / file, root / file)
        shutil.copy2(HERE / "strict_parent.rs", root / "strict_parent.rs")
        with (copied / "node/Cargo.toml").open("a") as manifest:
            manifest.write('\n[[bin]]\nname="strict-lane-audit"\npath="../../../strict_parent.rs"\nrequired-features=["benchmark"]\n')
        target = tmp / "cargo-target"
        env["CARGO_TARGET_DIR"] = str(target)
        cmd = ["cargo", "+stable", "build", "--locked", "--offline", "--release", "--jobs", str(jobs),
               "-p", "node", "--features", "benchmark", "--bin", "strict-lane-audit"]
        with (output / f"build-{name}.log").open("w") as log:
            subprocess.run(cmd, cwd=copied, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
        binary = output / f"parent-audit-{name}"
        shutil.copy2(target / "release/strict-lane-audit", binary)
    record = {
        "profile": name, "upstream": pin["commit"], "native_inputs_sha256": source_inputs,
        "shared_overlay_sha256": {f: sha(package / f) for f in ("verify_native.rs", "commit_evidence.rs")},
        "auditor_source_sha256": sha(HERE / "strict_parent.rs"), "auditor_binary_sha256": sha(binary),
        "compiler": subprocess.check_output(["rustc", "+stable", "--version"], text=True).strip(),
        "command": cmd,
    }
    (output / f"audit-{name}.json").write_text(json.dumps(record, indent=2) + "\n")
    print(name, record["auditor_binary_sha256"], flush=True)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cargo-home", type=Path)
    parser.add_argument("--profile", choices=("normal", "blips", "both"), default="both")
    parser.add_argument("--jobs", type=int, default=3)
    args = parser.parse_args()
    if args.checkout is None or args.jobs < 1:
        parser.error("supply a valid --checkout and a positive --jobs")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    for name in (("normal", "blips") if args.profile == "both" else (args.profile,)):
        build(args.checkout.resolve(strict=True), out, name, args.cargo_home, args.jobs)

"""Recreate the exact port delta against the pinned, instrumented Mysticeti reference."""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
PIN = "96fd83154bb5e168def9a81ee8f3e90e94e46a2e"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def port_lock(port):
    """The unified port belongs to the root workspace. Historical exports were standalone."""
    for name in ("Cargo.lock", "../../Cargo.lock"):
        candidate = port / name
        if candidate.is_file():
            return name, sha(candidate.read_bytes())
    raise ValueError("missing Mysticeti standalone or root workspace lock")


def audit(upstream, port, output):
    output.mkdir(parents=True, exist_ok=False)
    git = ["git", "-C", str(upstream)]
    if subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip() != PIN:
        raise ValueError("Wrong Mysticeti upstream pin")
    patch = (ROOT / "benchmark/patches/mysticeti-local.patch").read_bytes()
    if subprocess.check_output(git + ["diff", "HEAD"]) != patch:
        raise ValueError("Reference checkout must have exactly the recorded historical instrumentation")
    names = subprocess.check_output(git + [
        "ls-tree", "-r", "--name-only", PIN, "--", "crates/mysticeti-core", "crates/third-party/minibytes"
    ], text=True).splitlines()
    paths = {n: n for n in names}
    paths["src/bin/mysticeti_native.rs"] = "crates/mysticeti/src/main.rs"
    manifests = {}
    missing = []
    delta = []
    for target, original in sorted(paths.items()):
        dest = port / target
        if not dest.is_file():
            missing.append(original)
            continue
        base = subprocess.check_output(git + ["show", f"{PIN}:{original}"])
        instrumented = (upstream / original).read_bytes()
        candidate = dest.read_bytes()
        manifests[target] = {"reference_source": original, "pristine_sha256": sha(base),
                             "instrumented_sha256": sha(instrumented), "candidate_sha256": sha(candidate)}
        if candidate != instrumented:
            delta.extend(difflib.unified_diff(instrumented.decode().splitlines(keepends=True),
                         candidate.decode().splitlines(keepends=True), fromfile="instrumented/"+original,
                         tofile="core/mysticeti/"+target))
    added = {}
    for tree in ["src", "crates", "tests", "fixtures"]:
        for p in sorted((port/tree).rglob("*")):
            name = p.relative_to(port).as_posix()
            if p.is_file() and name not in paths:
                added[name] = sha(p.read_bytes())
    for name in ["Cargo.toml", "Cargo.lock", "LICENSE"]:
        if (port/name).is_file():
            added[name] = sha((port/name).read_bytes())
    output.joinpath("instrumented-to-port.patch").write_text("".join(delta))
    paper_lock = subprocess.check_output(git + ["show", f"{PIN}:Cargo.lock"])
    lock, lock_hash = port_lock(port)
    report = {"upstream_pin":PIN, "historical_instrumentation_sha256":sha(patch),
              "paper_cargo_lock_sha256":sha(paper_lock),
              "instrumented_reference_cargo_lock_sha256":sha((upstream/"Cargo.lock").read_bytes()),
              "in_tree_port_cargo_lock_sha256":lock_hash,
              "in_tree_port_cargo_lock":lock,
              "instrumented_to_port_patch_sha256":sha(output.joinpath("instrumented-to-port.patch").read_bytes()),
              "aligned_files":manifests,"upstream_files_outside_import":missing,"port_additions":added}
    output.joinpath("sources.json").write_text(json.dumps(report,indent=2)+"\n")
    changed = [n for n,v in manifests.items() if v["instrumented_sha256"] != v["candidate_sha256"]]
    print(f"{len(manifests)} aligned files, {len(changed)} changed vs instrumented reference, {len(added)} port additions")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--port", type=Path, default=ROOT/"core/mysticeti")
    parser.add_argument("--output", type=Path, required=True)
    args=parser.parse_args()
    audit(args.upstream, args.port, args.output)

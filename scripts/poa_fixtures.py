#!/usr/bin/env python3
"""Reproduce and verify the signed Delugi proposal fixtures in isolated scratch space."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

REVISION = "4e3e089c390a0ac473c1b2507d17c14965c0b5c2"
HARNESS_SHA256 = "28f227bf0c1b690e0fc61f8bc991d07788666245ca7586009494ffef9ae4db23"
ROOT = Path(__file__).resolve().parents[1]
RECIPE = Path(__file__).resolve().with_suffix("")
PROFILES = {
    "historical": {
        "uniform": (50, "uniform", 0),
        "skew": (50, "skew", 0),
        "regional": (50, "regional", 0),
        "regional100": (50, "regional", 100),
        "regional5000": (50, "regional", 5000),
    },
    "holdout": {
        f"n{n}-{network}-{rate}": (n, network, rate)
        for n in (31, 50) for network in ("near", "striped") for rate in (200, 3200)
    },
}
FIELDS = ("set", "profile", "n", "round", "proposal_ms", "m", "U", "bytes", "sha256")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instrument(tree):
    """Preserve the production core and original harness. Add one scratch test."""
    harness = tree / "core/delugi/tests/pipeline_composition.rs"
    if sha256(harness) != HARNESS_SHA256:
        raise ValueError("unexpected pinned Delugi test harness")
    src = harness.read_text()
    for old, new in (
        ("const BOUND: u64 = 100;", "const BOUND: u64 = 2000;"),
        ("[91; 32],", "fixture().instance(),"),
        ("if members == 50 {", "if members == 31 { wire::ResourceProfile::Complete32MibN31V1 } else if members == 50 {"),
        ("committee.bind_recovery(tag, BOUND, 4);", "committee.bind_recovery(tag, BOUND, 64);"),
        ("AvailabilityConfig::new(committee.clone(), 4).unwrap();",
         "AvailabilityConfig::new(committee.clone(), 64).unwrap();"),
        ("availability.clone(),\n                    4,", "availability.clone(),\n                    64,"),
        ("transactions(id, height, 1, 8)", "transactions(id, height, 1, 256)"),
        ("for _ in 0..512 {", "for _ in 0..8192 {"),
        ("self.now + delay,", "self.now + fixture().delay(from, recipient, delay),"),
    ):
        if old not in src:
            raise ValueError(f"missing harness anchor {old!r}")
        src = src.replace(old, new, 1)
    harness.with_name("poa_export.rs").write_text(src + "\n" + (RECIPE / "export.rs").read_text())


def generate_profile(tree, target, group, name, dest):
    n, network, rate = PROFILES[group][name]
    dest.mkdir(parents=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), POA_OUTPUT=str(dest), POA_N=str(n),
               POA_SET=group, POA_NAME=name, POA_NETWORK=network, POA_RATE=str(rate))
    run = subprocess.run([
        "cargo", "+stable", "test", "--locked", "--offline", "--release", "-p", "delugi-core",
        "--test", "poa_export", "export_signed_proposals", "--", "--exact", "--nocapture",
    ], cwd=tree, env=env, stdout=subprocess.PIPE, text=True, check=True)
    rows = [json.loads(line.removeprefix("POA_ROW ")) for line in run.stdout.splitlines()
            if line.startswith("POA_ROW ")]
    if [r["round"] for r in rows] != list(range(1, 9)):
        raise ValueError(f"{name}: expected eight signed proposals")
    for r in rows:
        path = dest / f"r{r['round']}.bin"
        if r["bytes"] != path.stat().st_size or not n <= r["U"] <= n * r["m"]:
            raise ValueError(f"{name}: invalid size or diversity at {path.name}")
        r.update(set=group, profile=name, n=n, sha256=sha256(path))
    return rows


def manifest(groups):
    """Bind schedules, metadata and byte-for-byte identities before releasing any output."""
    expected = {}
    with (RECIPE / "manifest.csv").open(newline="") as stream:
        reader = csv.DictReader(stream)
        if tuple(reader.fieldnames or ()) != FIELDS:
            raise ValueError("unrecognized fixture manifest schema")
        for row in reader:
            group, name = row["set"], row["profile"]
            key = group, name, int(row["round"])
            if key in expected or int(row["n"]) != PROFILES[group][name][0]:
                raise ValueError(f"duplicate or mismatched fixture {key}")
            expected[key] = row
    keys = {(g, name, r) for g in PROFILES for name in PROFILES[g] for r in range(1, 9)}
    if set(expected) != keys or len({r["sha256"] for r in expected.values()}) != len(keys):
        raise ValueError("missing, unexpected or repeated proposal in fixture manifest")
    return {k: v for k, v in expected.items() if k[0] in groups}


def verify(output, expected):
    """Check existing raw bytes independently of Rust and Cargo."""
    sizes = {}
    paths = set()
    for (group, name, r), row in expected.items():
        path = output / group / name / f"r{r}.bin"
        if (path.is_symlink() or not path.is_file() or path.stat().st_size != int(row["bytes"])
                or sha256(path) != row["sha256"]):
            raise ValueError(f"missing or changed signed proposal {path}")
        paths.add(path)
        sizes[group] = sizes.get(group, 0) + path.stat().st_size
    for group, size in sizes.items():
        files = set((output / group).rglob("*.bin"))
        if files != {p for p in paths if p.parent.parent.name == group}:
            raise ValueError(f"unexpected binary in {group}")
        print(f"{group}: {len(files)} proposals verified, {size:,} canonical bytes", flush=True)


def generate(output, scratch, groups, expected):
    import tarfile

    if output.exists() or output.is_symlink():
        raise FileExistsError(f"choose a new fixture directory: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    if scratch:
        scratch.mkdir(parents=True, exist_ok=True)
    # Each build has its own target. Cargo can otherwise reuse stale artifacts
    # between backdated Git archives with the same package versions.
    with tempfile.TemporaryDirectory(dir=scratch, prefix="poa-build-") as tmp, \
            tempfile.TemporaryDirectory(dir=output.parent, prefix=".poa-staging-") as stage:
        work = Path(tmp)
        tree = work / "tree"
        archive = work / "tree.tar"
        subprocess.run(["git", "archive", "--format=tar", f"--output={archive}", REVISION],
                       cwd=ROOT, check=True)
        with tarfile.open(archive) as tar:
            tar.extractall(tree, filter="data")
        instrument(tree)
        fixtures = Path(stage) / "fixtures"
        for group in groups:
            for name in PROFILES[group]:
                rows = generate_profile(tree, work / "target", group, name, fixtures / group / name)
                for r in rows:
                    key = group, name, r["round"]
                    if {k: str(r[k]) for k in FIELDS} != expected[key]:
                        raise ValueError(f"generated fixture differs from pinned record {key}")
                print(f"{group}/{name}: all eight proposals committed", flush=True)
        verify(fixtures, expected)
        fixtures.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new corpus directory, or existing one with --verify-only")
    parser.add_argument("--suite", choices=("all", *PROFILES), default="all")
    parser.add_argument("--work-dir", type=Path, help="parent for a temporary isolated build")
    parser.add_argument("--verify-only", action="store_true", help="check files against the manifest without building")
    args = parser.parse_args()
    groups = tuple(PROFILES) if args.suite == "all" else (args.suite,)
    expected = manifest(groups)
    if args.verify_only:
        verify(args.output.absolute(), expected)
    else:
        generate(args.output.absolute(), args.work_dir and args.work_dir.absolute(), groups, expected)


if __name__ == "__main__":
    main()

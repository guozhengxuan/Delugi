#!/usr/bin/env python3
"""Compare signed Delugi proposals offline with the unified or standalone Zstd pin."""
import argparse
import csv
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import tomllib

import poa_fixtures as fixtures

ROOT = fixtures.ROOT
MODES = ("R", "Z", "P", "PZ")
TEST = "compression::replay::signed_fixtures"
CARGO = ["cargo", "+stable"]
CRATES = ["core/delugi", "core/api"] + [
    "shared/" + item for item in
    ("metrics", "crypto", "mempool", "store", "network", "proposal-codec", "output", "runtime")
]


def zstd_packages(lock):
    packages = tomllib.loads(lock.read_text())["package"]
    versions = {p["name"]: (p["version"], p["checksum"]) for p in packages
                if p["name"] in {"zstd", "zstd-safe", "zstd-sys"}}
    if len(versions) != 3:
        raise ValueError("incomplete Zstd dependency pin")
    return versions


def unified_workspace(work, env):
    """Use the Delugi subset of the native build lock without fetching unrelated upstream trees."""
    for crate in CRATES + ["shared/store-rocksdb"]:
        shutil.copytree(ROOT / crate, work / crate, ignore=shutil.ignore_patterns("target", ".git"))
    fixture = Path("benchmark/fixtures/regional-replay/network-matrix.json")
    (work / fixture).parent.mkdir(parents=True)
    shutil.copyfile(ROOT / fixture, work / fixture)
    declarations = (ROOT / "Cargo.toml").read_text().split("[workspace.dependencies]", 1)[1]
    (work / "Cargo.toml").write_text(
        '[workspace]\nresolver = "2"\nexclude = ["shared/store-rocksdb"]\nmembers = '
        + json.dumps(CRATES) + "\n[workspace.dependencies]" + declarations)
    source = ROOT / "core/build/Cargo.lock"
    lock = work / "Cargo.lock"
    shutil.copyfile(source, lock)
    # Cargo prunes unrelated packages. Reject any drift in the complete codec stack.
    subprocess.run(CARGO + ["tree", "--offline", "-p", "delugi-core"], env=env,
                   cwd=work, stdout=subprocess.DEVNULL, check=True)

    def dependencies(path):
        return {(p["name"], p["version"], p.get("checksum"))
                for p in tomllib.loads(path.read_text())["package"] if "source" in p}

    if not dependencies(lock) <= dependencies(source) or zstd_packages(lock) != zstd_packages(source):
        raise ValueError("resolved codec differs from the native build lock")
    return work


def check(rows, expected):
    """Reject incomplete or reweighted cohorts, including omitted fallback rows."""
    seen = set()
    for row in rows:
        key = row["set"], row["profile"], row["round"]
        if key in seen:
            raise ValueError(f"duplicate proposal {key}")
        seen.add(key)
        if key in expected:
            saved = expected[key]
            if (row["sha256"] != saved["sha256"] or row["sizes"][0] != int(saved["bytes"])
                    or any(row[k] != int(saved[k]) for k in ("U", "n", "m"))):
                raise ValueError(f"fixture or column identity changed at {key}")
        if key[0] == "stress" and row["U"] != row["n"] * row["m"]:
            raise ValueError("stress profile did not maximize checkpoint diversity")
        r, z, p, pz = row["sizes"]
        if min(r, z, p, pz) <= 0 or z > r or p > r or pz > p:
            raise ValueError(f"invalid wire accounting at {key}")
        if row["forms"] != ["R", "Z" if z < r else "R", "P" if p < r else "R",
                             "PZ" if pz < p else ("P" if p < r else "R")]:
            raise ValueError(f"fallback misclassified at {key}")
    if seen != set(expected) | {("stress", f"n{n}-dispersed", 1) for n in (31, 50)}:
        raise ValueError("missing or unexpected replay samples")


def summary(group):
    sizes = [sum(r["sizes"][i] for r in group) for i in range(4)]
    metrics = dict(count=len(group), bytes=dict(zip(MODES, sizes)),
                   mean_diversity=statistics.mean(r["U"] / r["n"] for r in group),
                   pz_wins=sum(r["sizes"][3] < r["sizes"][1] for r in group),
                   p_vs_z=1 - sizes[2] / sizes[1], pz_vs_z=1 - sizes[3] / sizes[1],
                   fallbacks={mode: sum(r["forms"][i] != mode for r in group)
                              for i, mode in enumerate(MODES[1:], 1)})
    for op in ("encode_ns", "decode_ns"):
        metrics["median_" + op] = {
            mode: statistics.median(r[op][i] for r in group) for i, mode in enumerate(MODES)}
    return metrics


def summarize(rows):
    for suite in ("historical", "holdout", "stress"):
        data = [r for r in rows if r["set"] == suite]
        yield suite, summary(data)
        for dimension, key in [
                ("profile", lambda r: r["profile"]),
                ("committee", lambda r: r["n"]),
                ("history", lambda r: "bootstrap" if r["round"] <= 3 else "history3"),
                ("zstd_cap", lambda r: ("neither", "structured", "raw", "both")[
                    int(r["eligible"][0])*2 + int(r["eligible"][1])])]:
            for value in sorted({key(r) for r in data}):
                yield f"{suite}/{dimension}/{value}", summary([r for r in data if key(r) == value])


def write_csv(output, rows):
    with output.open("x", newline="") as stream:
        for i, sample in enumerate(rows):
            row = sample.copy()
            for field in ("sizes", "forms", "encode_ns", "decode_ns"):
                values = row.pop(field)
                for arm, value in zip(MODES, values):
                    row[f"{field}_{arm}"] = value
            row["raw_under_cap"], row["structured_under_cap"] = row.pop("eligible")
            if i == 0:
                writer = csv.DictWriter(stream, fieldnames=list(row), lineterminator="\n")
                writer.writeheader()
            writer.writerow(row)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("output", type=Path, help="fresh output directory")
    parser.add_argument("--lock", choices=("unified", "root"), default="unified")
    parser.add_argument("--trials", type=int, default=20, help="timed repetitions per proposal and arm")
    args = parser.parse_args()
    if args.trials < 4 or args.trials % 4:
        parser.error("--trials must be a positive multiple of four")
    expected = fixtures.manifest(fixtures.PROFILES)
    fixtures.verify(args.corpus.absolute(), expected)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="poa-replay-") as tmp:
        scratch = Path(tmp)
        log = scratch / "rows.jsonl"
        env = dict(os.environ, CARGO_TARGET_DIR=str(scratch / "target"),
                   POA_FIXTURES=str(args.corpus.absolute()), POA_TRIALS=str(args.trials),
                   POA_OUTPUT=str(log))
        if args.lock == "unified":
            cwd = unified_workspace(scratch, env)
            lock = ROOT / "core/build/Cargo.lock"
        else:
            cwd, lock = ROOT, ROOT / "Cargo.lock"
        subprocess.run(CARGO + ["test", "--offline", "--locked", "--release", "-p",
                                 "delugi-core", "--lib", TEST, "--", "--ignored", "--exact"],
                       cwd=cwd, env=env, check=True)
        rows = [json.loads(line) for line in log.read_text().splitlines()]
    check(rows, expected)
    write_csv(output / "measurements.csv", rows)
    results = dict(summarize(rows))
    report = dict(lock=args.lock, lock_sha256=fixtures.sha256(lock), zstd=zstd_packages(lock),
                  rust=subprocess.check_output(["rustc", "+stable", "--version"], text=True).strip(),
                  timed_repeats=args.trials, measurements_sha256=fixtures.sha256(output / "measurements.csv"),
                  groups=results)
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    for name, group in results.items():
        if "/" not in name:
            print(name, group["count"], group["bytes"], f'PZ vs Z {group["pz_vs_z"]:+.2%}')


if __name__ == "__main__":
    main()

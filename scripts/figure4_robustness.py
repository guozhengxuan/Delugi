#!/usr/bin/env python3
"""Sequential loopback-only panel A/B comparisons. No build, install or provisioning."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
CASES = tuple(f"{panel}-{protocol}-{arm}"
              for panel, protocols, fault in (("A", ("delugi", "raptr", "mysticeti"), "loss"),
                                              ("B", ("delugi", "raptr"), "delay"))
              for protocol in protocols for arm in ("control", fault))


def sha(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def inputs():
    def git(*args):
        return subprocess.check_output(["git", "--no-optional-locks", *args], cwd=ROOT)
    # Only paths and digests go into the manifest. Never collect workload keys.
    dirty = set(git("diff", "--name-only", "-z", "HEAD").decode().split("\0"))
    dirty.update(git("ls-files", "-o", "--exclude-standard", "-z", "--", "scripts", "core",
                     "shared", "tests").decode().split("\0"))
    return dict(head=git("rev-parse", "HEAD").decode().strip(),
                branch=git("branch", "--show-current").decode().strip(),
                dirty={p: sha(ROOT/p) if (ROOT/p).is_file() else None for p in sorted(dirty) if p},
                locks={p: sha(ROOT/p) for p in ("Cargo.lock", "core/build/Cargo.lock")})


def command(args, trial):
    panel, protocol, arm = trial.split("-")
    root = args.root_release
    binary = dict(delugi=root / "delugi-replica", mysticeti=root / "mysticeti-c-native",
                  raptr=args.raptr_release / "raptr-shared-node")[protocol]
    program = ROOT / "scripts" / f"figure4_{protocol}.py"
    cmd = [sys.executable, "-u", str(program), "--binary", str(binary),
           "--output", str(args.work / trial), "--publications", "--rate", str(args.rate),
           "--seed", str(args.seed)]
    if protocol == "delugi":
        cmd += ["--ordering-batch"]
    if protocol == "mysticeti":
        cmd += ["--cli", str(root / "mysticeti-node")]
    else:
        cmd += ["--proxy-workers", str(args.workers)]
    if panel == "A":
        cmd += ["--duration", "180", "--fault-at", "60", "--fault-end", "120", "--drain", "21"]
        if arm == "loss":
            cmd += ["--loss"]
    else:
        cmd += ["--duration", "30", "--fault-at", "5", "--fault-end", "14",
                "--drain", "10", "--trace", "--target-leader", str(args.peer)]
        if arm == "delay":
            cmd += ["--delay-ms", str(args.hold_ms)]
    return cmd


def verify_result(folder, args):
    from figure4_loss import verify
    name = folder.name
    panel, protocol, arm = name.split("-")
    result = json.loads((folder / "summary.json").read_bytes())
    log = json.loads(json.dumps(verify(folder / "omission")))
    expected = {"delugi": "BATCH", "raptr": "QS_BATCH", "mysticeti": "OWN_BLOCK"}
    if (result["status"] != "passed" or result["omissions"] != log
            or result["origins_sha256"] != sha(folder / "origins.csv.gz")
            or log["publication_kind"] != expected[protocol]
            or result["rate"] != args.rate or result["seed"] != args.seed
            or (log["dropped"] > 0) != (arm == "loss")
            or log["released"] != (18 if arm == "delay" else 0)
            or log["delay_us"] != (args.hold_ms * 1000 if arm == "delay" else 0)
            or (panel == "B" and log["early_peer"] != args.peer)):
        raise ValueError(f"run evidence mismatch {folder}")
    return dict(summary_sha256=sha(folder / "summary.json"),
                schedule_sha256=sha(folder / "omission/schedule.txt"),
                ledgers={file.name: sha(file) for file in sorted((folder / "omission").glob("*.csv"))},
                origin_sha256=result["origins_sha256"], proxy_sha256=sha(folder / "proxy.json"))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--root-release", type=Path)
    p.add_argument("--raptr-release", type=Path)
    p.add_argument("--only", choices=CASES, nargs="+", default=CASES)
    p.add_argument("--rate", type=int, default=100)
    p.add_argument("--seed", type=int, default=91)
    p.add_argument("--peer", type=int, default=4)
    p.add_argument("--hold-ms", type=int, default=8000)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()
    args.work = args.work.resolve()
    args.root_release = (args.root_release or args.work / "target/release").resolve()
    args.raptr_release = (args.raptr_release or args.work / "raptr/target/release").resolve()
    if (not 0 < args.rate <= 3600 or args.rate % 20 or not 1 <= args.peer < 20
            or not 1 <= args.hold_ms <= 10000 or not 1 <= args.workers <= 8):
        p.error("invalid local load, early peer, hold or worker count")
    if len(args.only) != len(set(args.only)):
        p.error("a case can appear only once")
    os.umask(0o077)
    if args.dry_run:
        print(json.dumps([command(args, trial) for trial in args.only], indent=2))
        return
    args.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    for trial in args.only:
        if any((args.work/(trial + suffix)).exists() for suffix in ("", ".log", ".run.json")):
            p.error(f"use a fresh path for {trial}")
    for trial in args.only:
        cmd = command(args, trial)
        manifest = dict(command=cmd, source=inputs(), started_ns=time.time_ns(),
                        binary_sha256=sha(cmd[cmd.index("--binary")+1]))
        print(time.strftime("%Y-%m-%d %H:%M:%S"), "starting", trial, flush=True)
        try:
            with (args.work / (trial + ".log")).open("x") as stream:
                subprocess.run(cmd, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT, check=True)
            manifest.update(verify_result(args.work / trial, args))
        finally:
            manifest.update(finished_ns=time.time_ns())
            with (args.work / (trial + ".run.json")).open("x") as stream:
                json.dump(manifest, stream, indent=2)
        print(time.strftime("%Y-%m-%d %H:%M:%S"), "verified", trial, flush=True)


if __name__ == "__main__":
    main()

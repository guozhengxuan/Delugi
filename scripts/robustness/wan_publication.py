"""Explicit opt-in publication experiments on authenticated benchmark workers.

No networking or provisioning here. A plan is canonical across workers. Its
time bounds are offsets from each validator's own native load epoch.
"""
from __future__ import annotations

from functools import lru_cache
import hashlib
import json
from pathlib import Path
import random
import shutil

ENV = "DELUGI_BENCH_PUBLICATION_DIR"
KINDS = {"delugi": "BATCH", "raptr": "QS_BATCH", "mysticeti-c": "OWN_BLOCK"}
FIELDS = {"kind", "control", "sender", "early_peer", "delay_ms", "start_s", "end_s", "seed"}


def validate(plan, n, protocol, duration_us=None):
    if (type(n) is not int or not 4 <= n <= 50 or protocol not in KINDS
            or (n != 50 and (n > 31 or n % 3 != 1))):
        raise ValueError("unsupported publication committee")
    if (not isinstance(plan, dict) or set(plan) != FIELDS
            or type(plan["control"]) is not bool or plan["kind"] not in ("loss", "delay")
            or any(type(plan[k]) is not int for k in FIELDS - {"control", "kind"})):
        raise ValueError("invalid publication test fields")
    if (not 0 <= plan["sender"] < n or not 0 <= plan["early_peer"] < n
            or plan["sender"] == plan["early_peer"] or not 0 <= plan["seed"] < 2**63):
        raise ValueError("invalid publication sender, peer or seed")
    if duration_us is None:
        duration_us = 60_000_000
    if (type(duration_us) is not int or duration_us > 60_000_000
            or not 0 < plan["start_s"] < plan["end_s"]
            or plan["end_s"] * 1_000_000 + plan["delay_ms"] * 1000 >= duration_us):
        raise ValueError("publication trial needs healthy, impaired and restored load")
    if plan["kind"] == "loss":
        if plan["delay_ms"] != 0:
            raise ValueError("loss and delay cannot be combined")
    elif protocol == "mysticeti-c" or not 1 <= plan["delay_ms"] <= 10_000:
        raise ValueError("asymmetric hold requires Delugi or Raptr and 1..10000 ms")
    return dict(plan)


@lru_cache(maxsize=8)
def _offsets(seed):
    # Use the same fixed-seed one-per-100 lottery as the local v2 fixture.
    rng = random.Random(seed)
    return " ".join(str(rng.randrange(100)) for _ in range(100_000)).encode("ascii")


def schedule(plan, n, protocol):
    p = validate(plan, n, protocol)
    loss = int(p["kind"] == "loss" and not p["control"])
    delay = 0 if p["control"] else p["delay_ms"] * 1000
    params = (p["start_s"] * 1_000_000, p["end_s"] * 1_000_000,
              p["sender"], loss, p["early_peer"], delay, n)
    return b"publication-v3 " + b" ".join(str(x).encode() for x in params) + b"\n" + _offsets(p["seed"]) + b"\n"


def stage(directory, plan, member, n, protocol):
    raw = schedule(plan, n, protocol)
    if type(member) is not int or member not in range(n):
        raise ValueError("invalid publication worker")
    directory = Path(directory)
    directory.mkdir(mode=0o700, exist_ok=False)
    f = directory / "schedule.txt"
    with f.open("xb") as stream:
        stream.write(raw)
    f.chmod(0o400)
    return {ENV: str(directory.resolve(strict=True))}


def names(i):
    return (f"replica-{i}.csv", f"release-{i}.csv")


def _check_source(folder, expected):
    path = folder / "schedule.txt"
    if (folder.is_symlink() or path.is_symlink() or not path.is_file()
            or path.stat().st_size != len(expected) or path.read_bytes() != expected):
        raise ValueError("publication schedule differs from the resolved plan")


def merge_member(folder, received, member, expected):
    """Merge just the two public ledgers for this authenticated connection."""
    source = Path(received)
    _check_source(source, expected)
    for name in names(member):
        path = source / name
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 2**31:
            raise ValueError(f"invalid publication ledger {name}")
        with path.open("rb") as src, (Path(folder)/name).open("xb") as dst:
            shutil.copyfileobj(src, dst, 1024*1024)


def file_hash(path):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 2**31:
        raise ValueError("missing, linked or oversized publication evidence")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify(folder, plan, n, protocol):
    """Fail closed on ineffective injection or mismatched control/repair records."""
    from figure4_loss import verify_publications

    root = Path(folder)
    raw = schedule(plan, n, protocol)
    _check_source(root, raw)
    files = {name for i in range(n) for name in names(i)}
    if {f.name for f in root.iterdir()} != files | {"schedule.txt"}:
        raise ValueError("unexpected or missing publication evidence")
    hashes = {f: file_hash(root/f) for f in sorted(files)}
    header, offsets = raw.splitlines()
    report = verify_publications(root, header.split()[1:-1], list(map(int, offsets.split())), n)
    delayed = plan["kind"] == "delay" and not plan["control"]
    loss = plan["kind"] == "loss" and not plan["control"]
    if (report["publication_kind"] != KINDS[protocol] or report["source"] <= 0
            or (report["dropped"] > 0) != loss
            or report["released"] != (n-2 if delayed else 0)):
        raise ValueError("ineffective or misdirected publication test")
    report.update(profile="publication-v3", protocol=protocol, members=n, plan=plan,
                  schedule_sha256=hashlib.sha256(raw).hexdigest(), ledgers=hashes,
                  scope="first payload publication per remote recipient, excluding repairs",
                  clock="each sender's elapsed time since its own workload epoch")
    # JSON round trips must compare equal when verifying an archived run.
    return json.loads(json.dumps(report))

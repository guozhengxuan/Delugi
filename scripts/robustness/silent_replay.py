#!/usr/bin/env python3
"""Run the signed Delugi and Commit Moonshot ordering engines on one virtual clock.

    python3 scripts/robustness/silent_replay.py --out /path/to/new/silent

The CSV rows use each protocol's common view-6 entry, taking the last correct
observer for commit and release. Individual event times use the absolute clock.
The leader stops processing at 30 ms, before it can send an optimistic view-6
proposal or the progress wave that admits round 8. All earlier sends remain in
flight. The healthy control has no stopped process. See silent_replay.rs for
framing of the signed packet archives and assertions on native marker payloads.
"""

import argparse
import csv
import hashlib
import itertools
import json
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DRIVER = Path(__file__).with_suffix(".rs").resolve()
BOUNDS = (20, 50, 100, 150, 200)
PROTOCOLS = {"Delugi": "delugi", "Commit Moonshot (3Δ)": "moon",
             "Commit Moonshot (2Δ/3Δ)": "moon-opt"}
HEADER = struct.Struct("<QIIBI")


def require(check, message):
    if not check:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(target):
    subprocess.run(["cargo", "build", "--offline", "--locked", "--release", "--lib",
                    "-p", "delugi-core", "-p", "delugi-moonshot", "--target-dir", target],
                   check=True, cwd=ROOT)
    lib = target / "release"
    exe = target / "silent-replay"
    subprocess.run(["rustc", "-O", "--edition=2021", "-L", f"dependency={lib / 'deps'}",
                    "--extern", f"delugi_core={lib / 'libdelugi_core.rlib'}",
                    "--extern", f"delugi_moonshot={lib / 'libdelugi_moonshot.rlib'}",
                    DRIVER, "-o", exe], check=True, cwd=ROOT)
    return exe


def packets(path, n, silent, delugi):
    """Check framing, sender liveness and monotonicity independently of the engine."""
    now = -1
    with path.open("rb") as stream:
        while raw := stream.read(HEADER.size):
            t, src, dst, family, length = HEADER.unpack(raw)
            require(src < n and (dst < n or dst == 2**32 - 1), f"unknown identity in {path}")
            require(family in ((0, 1) if delugi else (2,)), f"unexpected family in {path}")
            require(t >= now and not (silent and src == 5 and t >= 30), f"fault mismatch in {path}")
            require(0 < length <= 32 * 1024**2 and len(stream.read(length)) == length,
                    f"invalid frame in {path}")
            now = t
    require(now > 0, f"empty archive {path}")


def check(out, n):
    """Derive both successors' endpoints directly from each observer's events."""
    expected = set(itertools.product(("healthy", "silent"), BOUNDS, PROTOCOLS))
    traces = {key: {} for key in expected}

    def group(row):
        require((int(row["n"]), int(row["j"]), int(row["hop_ms"])) == (n, 6, 10),
                "wrong trial settings")
        return row["case"], int(row["Delta_ms"]), row["protocol"]

    with (out / f"events-{n}.csv").open(encoding="utf-8") as f:
        for row in csv.DictReader(f):
            events = traces[group(row)]
            key = int(row["replica"]), int(row["round"]), row["event"]
            require(key not in events, f"duplicate event {key}")
            events[key] = int(row["time_ms"]), row["digest"]

    with (out / f"summary-{n}.csv").open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    pending = set(itertools.product(expected, (1, 2)))
    for row in rows:
        key = case, bound, protocol = group(row)
        i = int(row["successor"])
        pending.remove((key, i))
        events = traces[key]
        silent = case == "silent"
        delugi = protocol == "Delugi"
        observers = set(range(n)) - ({5} if silent else set())
        starts = {events[p, 6, "enter"][0] for p in observers}
        require(len(starts) == 1, "unaligned view entry")
        start = starts.pop()
        r = 6 + i
        leader = (r - 1) % n
        modes = ("propose", "optimistic", "fallback", "normal")
        proposals = [(events[leader, r, mode][0], mode, events[leader, r, mode][1])
                     for mode in modes if (leader, r, mode) in events]
        proposed, mode, digest = min(proposals)
        require(len(bytes.fromhex(digest)) == 32, "missing proposal digest")
        require((proposed - start, mode) == (int(row["propose_ms"]), row["mode"]),
                "wrong first proposal")
        for endpoint in ("commit", "release"):
            receipts = [events[p, r, endpoint] for p in observers]
            require(all(d == digest for _, d in receipts) and row["original_survived"] == "true",
                    "successor digest changed")
            require(int(row[endpoint + "_ms"]) == max(t for t, _ in receipts) - start,
                    f"incorrect {endpoint} time")
        for p in observers:
            commit = events[p, r, "commit"][0]
            release = events[p, r, "release"][0]
            require(proposed <= commit <= release, "out-of-order timestamps")
            require((p, 5, "release") in events and ((p, 6, "commit") in events) != silent,
                    "invalid prehistory or failed round")
            if delugi and silent:
                require((5, 7, "prog") not in events and (p, 6, "vote") not in events,
                        "mute evidence contaminated")
                require(events[p, 6, "no_cer"][0] == events[p, 8, "enter"][0] + 2 * bound,
                        "wrong mute expiry")
                require(release == max(commit, events[p, 6, "no_vote_skip"][0]),
                        "unexpected delivery gap")
            elif silent:
                wait = (2 if PROTOCOLS[protocol] == "moon-opt" else 3) * bound
                require(events[p, 6, "timeout"][0] == start + wait and (p, 6, "vote") not in events,
                        "wrong Moonshot timeout")
            if not delugi:
                require(commit == release, "Moonshot commit already releases ancestors")
        proof = (str(max(events[p, 6, "no_vote_skip"][0] for p in observers) - start)
                 if delugi and silent else "")
        require(row["exclusion_ms"] == proof, "wrong exclusion time")
        if i == 1:
            packets(out / f"{PROTOCOLS[protocol]}-n{n}-{case}-d{bound}.bin", n, silent, delugi)
    require(not pending, f"missing trials {pending}")
    return rows


def reduce_runs(out):
    data = check(out, 7) + check(out, 31)
    with (out / "summary.csv").open("w", encoding="utf-8", newline="") as stream:
        csvout = csv.DictWriter(stream, fieldnames=list(data[0]), lineterminator="\n")
        csvout.writeheader()
        csvout.writerows(data)
    sources = [ROOT / "Cargo.lock", ROOT / "Cargo.toml", DRIVER, Path(__file__).resolve()]
    for name in ("delugi", "moonshot"):
        sources.extend((ROOT / "core" / name / "src").rglob("*.rs"))
    info = dict(
        revision=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        compiler=subprocess.check_output(["rustc", "--version"], text=True).strip(),
        timing="virtual ms, no CPU or sockets, one-way delay 10, immediate self delivery",
        muted={"leader_id": 5, "round": 6, "start_ms": 30},
        profiles=["recovery", "Commit Moonshot standard", "Commit Moonshot Fig. 10"],
        trials=len(data) // 2, sizes=[7, 31], bounds_ms=BOUNDS,
        sources={str(p.relative_to(ROOT)): sha(p) for p in sorted(sources)},
        outputs={p.name: sha(p) for p in sorted(out.iterdir()) if p.suffix in (".csv", ".bin")},
    )
    (out / "manifest.json").write_text(json.dumps(info, indent=2) + "\n")
    print(f"Verified {len(data)//2} signed executions and {len(data)} successor records in {out}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, help="reuse a Cargo build cache")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    require(not any(out.iterdir()), "choose an empty trial directory")
    with tempfile.TemporaryDirectory(prefix="silent-build-") as temp:
        exe = build(args.target_dir.resolve() if args.target_dir else Path(temp))
        for n in (7, 31):
            subprocess.run([exe, out, str(n)], check=True, cwd=ROOT)
    reduce_runs(out)


if __name__ == "__main__":
    main()

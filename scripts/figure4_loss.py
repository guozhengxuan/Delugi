"""Deterministic, per-sender logical omissions for the local Figure 4 replay."""
from collections import Counter
import csv
from pathlib import Path
import random


def prepare(directory, start_s, duration_s, *, loss=True, seed=91, sender=0, publication=None):
    """Write one read-only trial schedule. duration_s is the end of measurement."""
    start, end = int(start_s * 1_000_000), int(duration_s * 1_000_000)
    if not 0 <= start < end or not 0 <= sender < 20:
        raise ValueError("invalid interval or sender")
    directory = Path(directory).resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    rng = random.Random(seed)
    # Mysticeti consumes a single randrange(100) at the start of each group.
    # Include a position for the final, potentially incomplete group too.
    offsets = " ".join(str(rng.randrange(100)) for _ in range(100_000))
    schedule = directory / "schedule.txt"
    name = "publication-v2" if publication else "figure4-v1"
    extra = f" {publication[0]} {publication[1]}" if publication else ""
    schedule.write_text(f"{name} {start} {end} {sender} {int(bool(loss))}{extra}\n{offsets}\n")
    schedule.chmod(0o400)
    return str(directory)


def verify(directory, members=20):
    """Recheck every sender's ledger, including the zero-loss control."""
    directory = Path(directory)
    header, positions = (directory / "schedule.txt").read_text().splitlines()
    name, *params = header.split()
    if name == "publication-v2":
        return verify_publications(directory, params, list(map(int, positions.split())), members)
    start, end, sender, loss = map(int, params)
    positions = list(map(int, positions.split()))
    if (name != "figure4-v1" or not 0 <= start < end or loss not in (0, 1)
            or not 0 <= sender < members or not positions or not all(0 <= i < 100 for i in positions)):
        raise ValueError("invalid schedule")
    counts, dropped = Counter(), Counter()
    for src in range(members):
        with (directory / f"replica-{src}.csv").open(newline="") as file:
            reader = csv.reader(file)
            if next(reader) != ["elapsed_us", "sequence", "peer", "kind", "bytes", "omitted"]:
                raise ValueError("unexpected omission ledger")
            for seq, (us, i, dst, kind, size, bit) in enumerate(reader):
                expected = loss and src == sender and seq % 100 == positions[seq // 100]
                if (int(i) != seq or not start <= int(us) < end or int(dst) == src
                        or not 0 <= int(dst) < members or int(size) <= 0 or not kind
                        or int(bit) != int(expected)):
                    raise ValueError(f"incorrect omission event at sender {src}, message {seq}")
                counts[src] += 1
                if expected:
                    dropped[kind] += 1
    if len(counts) != members:
        raise ValueError("missing validator traffic during omission window")
    return {"source": counts[sender], "during": sum(counts.values()), "dropped": sum(dropped.values()),
            "by_kind": dict(dropped), "by_sender": dict(counts)}


def add_publication_options(parser):
    parser.add_argument("--publications", action="store_true",
                        help="v2 local schedule, initial payload copies only")
    parser.add_argument("--fault-end", type=int, help="exclusive end in seconds, before load stops")
    parser.add_argument("--delay-ms", type=int, default=0, help="hold only first affected publication")
    parser.add_argument("--target-leader", type=int, default=1, help="early remote peer for finite delay")


def prepare_trial(directory, args):
    if not args.publications:
        if args.delay_ms or args.fault_end is not None or args.target_leader != 1:
            raise ValueError("publication settings require --publications")
        return prepare(directory, args.fault_at, args.duration, loss=args.loss, seed=args.seed)
    if (args.fault_end is None or not 0 < args.fault_at < args.fault_end < args.duration
            or not 0 <= args.delay_ms <= 10000 or args.loss and args.delay_ms
            or args.delay_ms >= 1000 * (args.duration - args.fault_end)
            or not 1 <= args.target_leader < 20):
        raise ValueError("require one bounded publication schedule with continued load after restoration")
    return prepare(directory, args.fault_at, args.fault_end, loss=args.loss, seed=args.seed,
                   publication=(args.target_leader, args.delay_ms * 1000))


def verify_publications(directory, params, positions, members):
    """Recompute decisions from original-only per-peer ledgers, including delayed sends."""
    start, end, sender, loss, leader, delay = map(int, params)
    if (not 0 <= start < end or not 0 <= sender < members or not 0 <= leader < members
            or leader == sender or loss not in (0, 1) or not 0 <= delay <= 10_000_000
            or loss and delay or not positions or any(not 0 <= i < 100 for i in positions)):
        raise ValueError("invalid v2 schedule")
    counts, drops, sizes = Counter(), Counter(), Counter()
    kind, target, target_us = None, None, None
    lags = []
    target_peers = set()
    for src in range(members):
        copies, pending = set(), {}
        with (directory / f"replica-{src}.csv").open(newline="") as stream:
            reader = csv.reader(stream)
            if next(reader) != "elapsed_us,sequence,peer,kind,bytes,omitted,key,txs,delay_us,target".split(","):
                raise ValueError("unexpected publication ledger")
            for seq, row in enumerate(reader):
                us, i, peer, event, size, bit, key, txs, hold, marked = row
                us, peer, size, txs = map(int, (us, peer, size, txs))
                kind = kind or event
                if (event != kind or kind not in ("BATCH", "QS_BATCH", "OWN_BLOCK")
                        or not start <= us < end or int(i) != seq or not 0 <= peer < members
                        or peer == src or not key or (peer, key) in copies or size <= 0 or txs <= 0
                        or seq >= 100 * len(positions) or (kind == "OWN_BLOCK" and delay)):
                    raise ValueError(f"invalid initial copy at sender {src}, seq {seq}")
                copies.add((peer, key))
                if src == sender and target is None:
                    target, target_us = key, us
                chosen = src == sender and key == target
                if chosen:
                    target_peers.add(peer)
                dropped = loss and src == sender and seq % 100 == positions[seq // 100]
                wait = delay if chosen and peer != leader else 0
                if (int(bit), int(hold), int(marked)) != (int(dropped), wait, int(chosen)):
                    raise ValueError(f"incorrect publication decision at sender {src}, seq {seq}")
                if wait:
                    pending[peer, key] = us + wait
                counts[src] += 1
                sizes[txs] += 1
                if dropped:
                    drops[kind] += 1
        with (directory / f"release-{src}.csv").open(newline="") as stream:
            reader = csv.reader(stream)
            if next(reader) != ["elapsed_us", "peer", "key"]:
                raise ValueError("unexpected release ledger")
            for us, peer, key in reader:
                due = pending.pop((int(peer), key), None)
                if due is None or int(us) < due:
                    raise ValueError("unexpected, duplicate or premature release")
                lags.append(int(us) - due)
        if pending:
            raise ValueError("delayed copy never accepted by transport")
    if len(counts) != members:
        raise ValueError("missing validator publications in scheduled interval")
    if kind != "OWN_BLOCK" and target_peers != set(range(members)) - {sender}:
        raise ValueError("target fan-out incomplete")
    return dict(profile="publication-v2", source=counts[sender], during=sum(counts.values()),
                dropped=sum(drops.values()), by_kind=dict(drops), by_sender=dict(counts),
                publication_kind=kind, copy_tx_histogram=dict(sizes), target_key=target,
                target_us=target_us, early_peer=leader, released=len(lags),
                max_release_lag_us=max(lags, default=None), delay_us=delay,
                fault_at_us=start, fault_end_us=end)

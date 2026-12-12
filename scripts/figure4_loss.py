"""Deterministic, per-sender logical omissions for the local Figure 4 replay."""
from collections import Counter
import csv
from pathlib import Path
import random


def prepare(directory, start_s, duration_s, *, loss=True, seed=91, sender=0):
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
    schedule.write_text(f"figure4-v1 {start} {end} {sender} {int(bool(loss))}\n{offsets}\n")
    schedule.chmod(0o400)
    return str(directory)


def verify(directory, members=20):
    """Recheck every sender's ledger, including the zero-loss control."""
    directory = Path(directory)
    header, positions = (directory / "schedule.txt").read_text().splitlines()
    name, *params = header.split()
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

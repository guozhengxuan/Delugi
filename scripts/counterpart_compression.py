"""Measure canonical protocol payloads with the shared codec, offline only.

Build the wire_savings example from shared-proposal-codec and point --probe at
that executable. Supply one serialized message per .bin file in a private tree
grouped by protocol and message type. Each directory is one series. Only use
public protocol messages here, never trial keys, configuration or plaintext logs.
"""

import argparse
import csv
import hashlib
import io
import itertools
import re
import statistics
import struct
import subprocess
from pathlib import Path

MAX_INPUT = 64 << 20
MAX_BATCH = 8 << 20
HEADER = ["index", "raw_bytes", "wire_bytes", "mode", "encode_ns", "decode_ns"]


def samples(root):
    """Read bounded records. Do not accidentally follow external sample links."""
    for path in sorted(root.rglob("*.bin")):
        parts = path.relative_to(root).parts
        if len(parts) < 3 or any(not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", p)
                                  for p in parts[:-1]):
            raise ValueError("expected protocol/type/*.bin with simple directory names")
        if (path.is_symlink() or not path.is_file() or
                any(parent.is_symlink() for parent in path.parents if parent.is_relative_to(root))):
            raise ValueError("expected regular sample files inside the corpus")
        size = path.stat().st_size
        if not 0 < size <= MAX_INPUT:
            raise ValueError("empty or oversized sample")
        with path.open("rb") as f:
            payload = f.read(size + 1)
        if len(payload) != size:
            raise ValueError("sample length changed during the read")
        yield "/".join(parts[:-1]), payload


def measure(probe, records):
    """Use bounded batches, with an independent frame for every message."""
    data = bytearray()
    identities = []

    def flush():
        output = subprocess.run([str(probe)], input=bytes(data), stdout=subprocess.PIPE,
                                check=True, timeout=120).stdout
        reader = csv.DictReader(io.StringIO(output.decode("ascii")))
        if reader.fieldnames != HEADER:
            raise ValueError("unexpected wire_savings output")
        for i, (identity, row) in enumerate(zip(identities, reader, strict=True)):
            group, digest, size = identity
            index, raw, wire, encode, decode = (int(row[k]) for k in HEADER if k != "mode")
            mode = row["mode"]
            if (index != i or raw != size or not 0 < wire <= raw
                    or mode not in ("zstd-1", "raw", "over-limit")
                    or (wire < raw) != (mode == "zstd-1") or min(encode, decode) < 0):
                raise ValueError("inconsistent wire_savings row")
            yield dict(series=group, sha256=digest, raw_bytes=raw, wire_bytes=wire,
                       mode=mode, encode_ns=encode, decode_ns=decode)
        data.clear()
        identities.clear()

    for group, payload in records:
        if identities and (len(data) + len(payload) + 4 > MAX_BATCH or len(identities) >= 4096):
            yield from flush()
        identities.append((group, hashlib.sha256(payload).hexdigest(), len(payload)))
        data.extend(struct.pack("<I", len(payload)))
        data.extend(payload)
    if identities:
        yield from flush()


def summarize(rows):
    for series, values in itertools.groupby(sorted(rows, key=lambda r: r["series"]),
                                            key=lambda r: r["series"]):
        subset = list(values)
        raw = sum(r["raw_bytes"] for r in subset)
        wire = sum(r["wire_bytes"] for r in subset)
        encoded = [r for r in subset if r["mode"] == "zstd-1"]
        yield dict(series=series, messages=len(subset), compressed=len(encoded),
                   over_limit=sum(r["mode"] == "over-limit" for r in subset),
                   total_raw_bytes=raw, total_wire_bytes=wire,
                   saved_percent=round(100 * (raw - wire) / raw, 3),
                   median_raw_bytes=statistics.median(r["raw_bytes"] for r in subset),
                   median_wire_bytes=statistics.median(r["wire_bytes"] for r in subset),
                   median_encode_ns=statistics.median(r["encode_ns"] for r in subset),
                   median_decode_ns=statistics.median(r["decode_ns"] for r in encoded) if encoded else "")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = list(measure(args.probe.resolve(strict=True), samples(args.input.resolve(strict=True))))
    if not rows:
        parser.error("no canonical .bin samples found")
    summary = list(summarize(rows))
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    for filename, records in (("samples.csv", rows), ("series.csv", summary)):
        with (args.output / filename).open("x", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(records[0]))
            writer.writeheader()
            writer.writerows(records)
    print(f"Measured {len(rows)} payloads in {len(summary)} series. "
          "Excludes transport headers and traffic frequency.")


if __name__ == "__main__":
    main()

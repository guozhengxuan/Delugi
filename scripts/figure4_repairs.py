#!/usr/bin/env python3
"""Audit a local Mysticeti-C publication-v2 archive, offline and read-only.

    python3 scripts/figure4_repairs.py TRIAL [--csv]

A request is matched by full BlockReference and omitted recipient. The native
send_blocks handler sends zero or more Blocks then BlockNotFound(missing), even
when missing is empty. With one uninterrupted connection per pair the latter
delimits FIFO responses. Frame observations precede proxy delay and delivery.
"""
import argparse
from collections import defaultdict, deque
import csv
import hashlib
import json
import math
from pathlib import Path
import struct
import sys

from figure4_loss import verify

TYPES = ["Subscribe", "Block", "RequestBlocks", "BlockNotFound"]
FIELDS = ["seconds", "source", "destination", "message_type", "omitted", "references"]
COLUMNS = ("sender", "recipient", "reference", "round", "txs", "drop_native_us",
           "other_copy_proxy_us", "request_count", "not_found_count", "pending_count",
           "first_request_proxy_us", "first_response_proxy_us", "responder",
           "matched_request_proxy_us", "unmatched_blocks", "state",
           "drop_to_first_request_upper_us", "drop_to_response_upper_us",
           "other_copy_to_first_request_us", "first_request_to_response_us",
           "matched_request_to_response_us")


def reference(key):
    """The pinned 56-byte reference encodes author, round, length and digest."""
    if not isinstance(key, str) or len(key) != 112 or bytes.fromhex(key).hex() != key:
        raise ValueError("malformed block reference")
    author, height, length = struct.unpack_from("<QQQ", bytes.fromhex(key))
    if author >= 20 or length != 32:
        raise ValueError("unexpected block reference encoding")
    return author, height


def find_drops(folder, sender):
    drops = {}
    with (folder / f"replica-{sender}.csv").open(newline="") as stream:
        for row in csv.DictReader(stream):
            key, peer = row["key"], int(row["peer"])
            author, height = reference(key)
            if author != sender or not height or row["kind"] != "OWN_BLOCK":
                raise ValueError("publication is not a sender-owned block")
            if row["omitted"] == "1":
                drops[peer, key] = dict(sender=sender, recipient=peer, reference=key,
                    round=height, txs=int(row["txs"]), drop_native_us=int(row["elapsed_us"]),
                    request_count=0, not_found_count=0, pending_count=0,
                    first_request_proxy_us=None, first_response_proxy_us=None,
                    responder=None, matched_request_proxy_us=None, unmatched_blocks=0)
    return drops


def match(drops, events):
    # Queue all requests, even those without affected keys, to preserve each
    # connection's response boundaries for multi-key requests and retries.
    outstanding = defaultdict(deque)
    sibling = {}
    previous = -1
    for sec, src, dst, kind, omitted, refs in events:
        if (type(sec) not in (int, float) or not math.isfinite(sec)
                or any(type(i) is not int or not 0 <= i < 20 for i in (src, dst))
                or src == dst or type(kind) is not int or kind not in range(4)
                or omitted is not False or not isinstance(refs, list)
                or (kind == 0 and refs) or (kind == 1 and len(refs) != 1)
                or (kind == 2 and not refs) or len(set(refs)) != len(refs)):
            raise ValueError("unexpected or impaired proxy frame")
        t = round(sec * 1_000_000)
        if t < previous:
            raise ValueError("proxy events out of order")
        previous = t
        for key in refs:
            reference(key)
        if kind == 2:
            outstanding[src, dst].append((t, set(refs), {}))
            for key in refs:
                drop = drops.get((src, key))
                if drop is None:
                    continue
                if t < drop["drop_native_us"]:
                    raise ValueError("request predates omitted publication")
                drop["request_count"] += 1
                drop["pending_count"] += 1
                if drop["first_request_proxy_us"] is None:
                    drop["first_request_proxy_us"] = t
        elif kind == 1:
            key, = refs
            drop = drops.get((dst, key))
            if drop is None:
                if src == reference(key)[0]:
                    sibling.setdefault(key, t)
                continue
            if t < drop["drop_native_us"]:
                raise ValueError("matching block predates omitted publication")
            queue = outstanding[dst, src]
            if queue and key in queue[0][1] and key not in queue[0][2]:
                queue[0][2][key] = t
            else:
                drop["unmatched_blocks"] += 1
        elif kind == 3:
            queue = outstanding[dst, src]
            if not queue:
                raise ValueError("orphan BlockNotFound terminator")
            sent, requested, blocks = queue.popleft()
            if not set(refs) <= requested:
                raise ValueError("BlockNotFound names unrequested reference")
            for key in requested:
                drop = drops.get((dst, key))
                if drop is None:
                    continue
                drop["pending_count"] -= 1
                if key in refs:
                    drop["not_found_count"] += 1
                    if key in blocks:
                        drop["unmatched_blocks"] += 1
                    continue
                if key not in blocks:
                    raise ValueError("missing Block for completed request")
                # A later request to a different peer may finish first.
                if drop["first_response_proxy_us"] is None or blocks[key] < drop["first_response_proxy_us"]:
                    drop.update(first_response_proxy_us=blocks[key], matched_request_proxy_us=sent,
                                responder=src)
    for drop in drops.values():
        start = drop["drop_native_us"]
        request = drop["first_request_proxy_us"]
        response = drop["first_response_proxy_us"]
        other = sibling.get(drop["reference"])
        state = ("matched_response" if response is not None else
                 "no_request_observed" if request is None else
                 "open_request" if drop["pending_count"] else "not_found")
        drop.update(state=state, other_copy_proxy_us=other,
                    drop_to_first_request_upper_us=request - start if request is not None else None,
                    drop_to_response_upper_us=response - start if response is not None else None,
                    other_copy_to_first_request_us=request - other if request is not None and other is not None else None,
                    first_request_to_response_us=response - request if response is not None else None,
                    matched_request_to_response_us=response - drop["matched_request_proxy_us"] if response is not None else None)
    return list(drops.values())


def analyze(directory):
    root = Path(directory)
    folder = root / "omission"
    summary = json.loads((root / "summary.json").read_bytes())
    raw = (root / "events.json").read_bytes()
    proxy = json.loads(raw)
    if (summary["status"] != "passed" or summary.get("publications") is not True
            or summary.get("publication_kind") != "OWN_BLOCK" or summary["sender"] != 0
            or summary["sessions_at_stop"] != 190 or summary["closed_before_stop"] != 0
            or proxy["types"] != TYPES or proxy["fields"] != FIELDS
            or proxy["errors"] or proxy["counts"] != summary["counts"]):
        raise ValueError("expected a passed, continuous 20-member Mysticeti publication trial")
    audit = verify(folder)
    header = (folder / "schedule.txt").read_text().splitlines()[0].split()
    if (audit.get("profile") != "publication-v2" or audit["publication_kind"] != "OWN_BLOCK"
            or int(header[3]) != summary["sender"] or bool(int(header[4])) != summary["loss"]
            or audit["fault_at_us"] != summary["fault_at_s"] * 1_000_000
            or audit["fault_end_us"] != summary["fault_end_s"] * 1_000_000
            or json.loads(json.dumps(audit)) != summary["omissions"]):
        raise ValueError("trial summary differs from verified publication schedule")
    drops = find_drops(folder, summary["sender"])
    if len(drops) != audit["dropped"]:
        raise ValueError("omitted copy count differs from ledger")
    rows = match(drops, proxy["events"])
    return dict(profile="mysticeti-publication-repairs-v1", events_sha256=hashlib.sha256(raw).hexdigest(),
                eligible_sender_copies=audit["source"], omitted=len(rows),
                copies_requested=sum(r["request_count"] > 0 for r in rows),
                copies_with_response=sum(r["state"] == "matched_response" for r in rows),
                notes=[
                    "One row per omitted remote copy. Empty times mean unobserved through capture.",
                    "The proxy starts before the cohort barrier opens. Subtracting sender-local drop time "
                    "from proxy elapsed time gives an upper estimate with unknown startup skew.",
                    "Other-copy time is the first observed author send of the same block to a different peer.",
                    "Request and reverse Block times use the same proxy clock. A match requires a completed "
                    "response sequence. No receipt, validation, materialization or causal attribution is implied.",
                ], copies=rows)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    cli.add_argument("--csv", action="store_true", help="emit one row per omitted copy")
    args = cli.parse_args()
    report = analyze(args.directory)
    if args.csv:
        writer = csv.DictWriter(sys.stdout, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(report["copies"])
    else:
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

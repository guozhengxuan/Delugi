#!/usr/bin/env python3
"""Produce autobahn_blips_oracle_v2.json with exact per-author Header::genesis_headers parent digests.

Leaves v1 files (autobahn_blips_oracle.json and SHA256SUMS) completely untouched.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

OUT = Path("/tmp/delugi-gemini-oracles-dec4")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha512_32(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()[:32]


def autobahn_genesis_header_digest(author_raw32: bytes) -> bytes:
    """Exact Header { author, ..Default::default() }.digest() from primary/src/messages.rs:483-517, 573-595.

    Hashes: author[32] || 0u64_le[8] || parent_cert.header_digest([0u8; 32]).
    """
    assert len(author_raw32) == 32
    h = hashlib.sha512()
    h.update(author_raw32)
    h.update(struct.pack("<Q", 0))
    h.update(b"\x00" * 32)
    return h.digest()[:32]


def autobahn_header_digest(
    author: bytes, height: int, payload_map: list[tuple[bytes, int]], parent_header_digest: bytes
) -> bytes:
    h = hashlib.sha512()
    h.update(author)
    h.update(struct.pack("<Q", height))
    for batch_dig, worker_id in sorted(payload_map, key=lambda item: item[0]):
        h.update(batch_dig)
        h.update(struct.pack("<I", worker_id))
    h.update(parent_header_digest)
    return h.digest()[:32]


def autobahn_prepare_and_confirm_ids(slot: int, view: int) -> tuple[bytes, bytes]:
    prepare_id = sha512_32(struct.pack("<QQB", slot, view, 0))
    confirm_id = sha512_32(struct.pack("<QQ", slot, view) + prepare_id + b"\x01")
    return prepare_id, confirm_id


def autobahn_app_payload(origin: int, sequence: int, useful_bytes: int) -> bytes:
    return (
        b"\x01"
        + b"\x00" * 7
        + b"DLGCOH01"
        + struct.pack("<QQQ", origin, sequence, useful_bytes)
        + bytes((origin + sequence + i) % 251 for i in range(useful_bytes))
    )


def autobahn_request_id(payload: bytes) -> str:
    origin, seq, _ = struct.unpack_from("<QQQ", payload, 16)
    return f"{origin}:{seq}:{hashlib.blake2b(payload[8:], digest_size=32).hexdigest()}"


def autobahn_encode_worker_batch(txs: list[bytes]) -> tuple[bytes, str]:
    raw = struct.pack("<IQ", 0, len(txs)) + b"".join(
        struct.pack("<Q", len(tx)) + tx for tx in txs
    )
    return raw, sha512_32(raw).hex()


def main() -> None:
    v1 = json.loads((OUT / "autobahn_blips_oracle.json").read_text())

    raw_keys = [
        Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(f"gemini-autobahn-blips-key-{i}".encode()).digest()
        )
        for i in range(4)
    ]
    key_pairs = sorted(
        [(k.public_key().public_bytes_raw(), k) for k in raw_keys], key=lambda item: item[0]
    )
    pubs = [p for p, _ in key_pairs]
    privs = [k for _, k in key_pairs]

    genesis_by_author = {p.hex(): autobahn_genesis_header_digest(p).hex() for p in pubs}

    def leader_index(slot: int, view: int) -> int:
        return (view + slot) % 4

    batches = {}
    headers_by_lane_height: dict[tuple[int, int], dict] = {}
    for height in (1, 2):
        for lane in range(4):
            seq_base = (height - 1) * 2
            txs = [
                autobahn_app_payload(lane, seq_base, 32),
                autobahn_app_payload(lane, seq_base + 1, 32),
            ]
            raw_batch, bdig_hex = autobahn_encode_worker_batch(txs)
            bdig = bytes.fromhex(bdig_hex)
            parent_dig = (
                autobahn_genesis_header_digest(pubs[lane])
                if height == 1
                else bytes.fromhex(headers_by_lane_height[(lane, height - 1)]["header_id"])
            )
            hdig = autobahn_header_digest(pubs[lane], height, [(bdig, 0)], parent_dig)
            sig = privs[lane].sign(hdig)
            batches[bdig_hex] = {
                "batch_digest": bdig_hex,
                "lane_origin": lane,
                "raw_bincode_hex": raw_batch.hex(),
                "request_ids": [autobahn_request_id(tx) for tx in txs],
            }
            headers_by_lane_height[(lane, height)] = {
                "slot_assigned": height,
                "height": height,
                "lane": lane,
                "author": pubs[lane].hex(),
                "parent_id": parent_dig.hex(),
                "header_id": hdig.hex(),
                "signature_hex": sig.hex(),
                "batches": [bdig_hex],
            }

    def linearize_slot(slot_headers: list[dict], prev: dict[str, dict]) -> list[dict]:
        ordered = sorted(slot_headers, key=lambda h: (h["height"], h["author"], h["header_id"]))
        for h in ordered:
            p = prev.get(h["author"])
            if p is None:
                assert h["height"] == 1 and h["parent_id"] == genesis_by_author[h["author"]]
                assert h["parent_id"] != "00" * 32
            else:
                assert h["height"] == p["height"] + 1 and h["parent_id"] == p["header_id"]
            prev[h["author"]] = h
        return ordered

    prev_healthy: dict[str, dict] = {}
    s1_hdrs = linearize_slot([headers_by_lane_height[(l, 1)] for l in range(4)], prev_healthy)
    s2_hdrs = linearize_slot([headers_by_lane_height[(l, 2)] for l in range(4)], prev_healthy)
    p1_v1, _ = autobahn_prepare_and_confirm_ids(1, 1)
    p2_v1, _ = autobahn_prepare_and_confirm_ids(2, 1)
    fast_qc_s1 = {
        "slot": 1,
        "view": 1,
        "path": "fast_3f_plus_1_prepare",
        "qc_id_hex": p1_v1.hex(),
        "leader_index": leader_index(1, 1),
        "leader_author": pubs[leader_index(1, 1)].hex(),
        "votes": [
            {"voter": pubs[i].hex(), "signature_hex": privs[i].sign(p1_v1).hex()}
            for i in range(4)
        ],
    }
    fast_qc_s2 = {
        "slot": 2,
        "view": 1,
        "path": "fast_3f_plus_1_prepare",
        "qc_id_hex": p2_v1.hex(),
        "leader_index": leader_index(2, 1),
        "leader_author": pubs[leader_index(2, 1)].hex(),
        "votes": [
            {"voter": pubs[i].hex(), "signature_hex": privs[i].sign(p2_v1).hex()}
            for i in range(4)
        ],
    }
    healthy_outputs = []
    for h in s1_hdrs + s2_hdrs:
        for bdig in h["batches"]:
            for rid in batches[bdig]["request_ids"]:
                healthy_outputs.append(
                    {
                        "output_index": len(healthy_outputs),
                        "slot": h["slot_assigned"],
                        "header_id": h["header_id"],
                        "exact_batch_id": bdig,
                        "request_id": rid,
                    }
                )

    prev_blip: dict[str, dict] = {}
    blip_s1_hdrs = linearize_slot(
        [headers_by_lane_height[(l, 1)] for l in (0, 1, 3)], prev_blip
    )
    blip_s2_hdrs = linearize_slot(
        [headers_by_lane_height[(2, 1)]] + [headers_by_lane_height[(l, 2)] for l in range(4)],
        prev_blip,
    )
    p1_v2, c1_v2 = autobahn_prepare_and_confirm_ids(1, 2)
    slow_qc_s1_v2 = {
        "slot": 1,
        "view": 2,
        "failed_view_1_leader_index": leader_index(1, 1),
        "view_2_leader_index": leader_index(1, 2),
        "path": "slow_2f_plus_1_confirm",
        "prepare_id_hex": p1_v2.hex(),
        "confirm_qc_id_hex": c1_v2.hex(),
        "prepare_votes": [
            {"voter": pubs[i].hex(), "signature_hex": privs[i].sign(p1_v2).hex()}
            for i in (0, 1, 3)
        ],
        "confirm_votes": [
            {"voter": pubs[i].hex(), "signature_hex": privs[i].sign(c1_v2).hex()}
            for i in (0, 1, 3)
        ],
        "blips_write_to_log_flag": {
            "TempBlip_1": True,
            "Failure_2_during_async": False,
            "observer_slot_journal_still_emitted": True,
        },
    }
    blip_outputs = []
    for slot_num, hdrs in ((1, blip_s1_hdrs), (2, blip_s2_hdrs)):
        for h in hdrs:
            for bdig in h["batches"]:
                for rid in batches[bdig]["request_ids"]:
                    blip_outputs.append(
                        {
                            "output_index": len(blip_outputs),
                            "committed_in_slot": slot_num,
                            "height": h["height"],
                            "header_id": h["header_id"],
                            "exact_batch_id": bdig,
                            "request_id": rid,
                        }
                    )

    withheld_batch = s1_hdrs[0]["batches"][0]
    v2 = dict(v1)
    v2["schema"] = 2
    v2["oracle_id"] = "autobahn-blips-phase1-oracle-v2"
    v2["supersedes_v1_note"] = (
        "Fixes height-1 parent_cert.header_digest from [0u8; 32] in v1 (kept intact) to the exact "
        "per-author Header::genesis_headers(committee)[&author].digest() = "
        "SHA512(author_raw32[32] || 0u64_le[8] || [0u8; 32])[..32] required by "
        "primary/src/core.rs:2614 and primary/src/synchronizer.rs:386."
    )
    v2["deterministic_reference_histories"] = {
        "sorted_committee_public_keys_hex": [p.hex() for p in pubs],
        "genesis_header_digests_by_author_hex": genesis_by_author,
        "private_key_seeds": [f"gemini-autobahn-blips-key-{i}" for i in range(4)],
        "batches": batches,
        "headers": list(headers_by_lane_height.values()),
        "schedules": {
            "healthy_fast_path": {
                "description": "4 nodes, 2 slots, view=1 fast-path 4/4 Prepare QCs, per-author genesis parent digests, canonical (height, author, header_id) slot zipper.",
                "qcs": [fast_qc_s1, fast_qc_s2],
                "ordered_outputs": healthy_outputs,
                "ordered_request_ids_sha256": sha256_bytes(
                    json.dumps([o["request_id"] for o in healthy_outputs]).encode()
                ),
            },
            "blip_view_change_slow_path": {
                "description": "Slot 1 view 1 leader (index 2) suffers TempBlip(1)/Failure(2); {0,1,3} timeout into view 2 (leader index 3), commit lanes {0,1,3} via 3/4 Confirm QC; Slot 2 commits delayed lane-2 height 1 before height 2.",
                "slot_1_slow_qc": slow_qc_s1_v2,
                "slot_1_linearized_headers": [h["header_id"] for h in blip_s1_hdrs],
                "slot_2_linearized_headers": [h["header_id"] for h in blip_s2_hdrs],
                "ordered_outputs": blip_outputs,
                "ordered_request_ids_sha256": sha256_bytes(
                    json.dumps([o["request_id"] for o in blip_outputs]).encode()
                ),
            },
            "missing_worker_batch_stall_and_release": {
                "description": "Slot 1 and Slot 2 complete in slots.jsonl at replica 1 while withheld_batch is absent; contiguous materializer emits 0 outputs (payload_blocked_headers=8) until repaired, then emits all 16 outputs in exact healthy_fast_path order.",
                "withheld_batch_digest": withheld_batch,
                "while_missing_expected": {
                    "contiguous_headers_materialized": 0,
                    "payload_blocked_headers": 8,
                    "emitted_output_count": 0,
                },
                "after_repair_expected": {
                    "contiguous_headers_materialized": 8,
                    "payload_blocked_headers": 0,
                    "emitted_output_count": 16,
                    "ordered_request_ids_sha256": sha256_bytes(
                        json.dumps([o["request_id"] for o in healthy_outputs]).encode()
                    ),
                },
            },
        },
    }
    v2["negative_controls"] = list(v1["negative_controls"]) + [
        {
            "id": "NC-ABB-5",
            "name": "height_1_zero_parent_digest_rejected_by_synchronizer",
            "input": "Height-1 Header with parent_cert.header_digest == [0u8; 32] instead of Header::genesis_headers(committee)[&author].digest()",
            "expected": "Synchronizer::get_parent_header (synchronizer.rs:386) does not match genesis_headers[&author].digest() andwithholds parent resolution.",
        }
    ]

    # Self-verify all signatures & genesis parent digests before writing
    for h in v2["deterministic_reference_histories"]["headers"]:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(h["author"])).verify(
            bytes.fromhex(h["signature_hex"]), bytes.fromhex(h["header_id"])
        )
        if h["height"] == 1:
            expected_gen = autobahn_genesis_header_digest(bytes.fromhex(h["author"])).hex()
            assert h["parent_id"] == expected_gen
            assert h["parent_id"] != "00" * 32

    out_path = OUT / "autobahn_blips_oracle_v2.json"
    out_path.write_text(json.dumps(v2, indent=2, sort_keys=True) + "\n")
    print("Wrote", out_path, "sha256=", sha256_bytes(out_path.read_bytes()))


if __name__ == "__main__":
    main()

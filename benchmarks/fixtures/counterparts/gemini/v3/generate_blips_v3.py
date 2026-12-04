#!/usr/bin/env python3
"""Produce /tmp/delugi-gemini-oracles-dec4-v3 with BLAKE2b-512[..32] request IDs and signed height-2 parent_cert votes.

Preserves /tmp/delugi-gemini-oracles-dec4 (v1) and /tmp/delugi-gemini-oracles-dec4-v2 (v2) intact.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import struct

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

V1_DIR = Path("/tmp/delugi-gemini-oracles-dec4")
OUT = Path("/tmp/delugi-gemini-oracles-dec4-v3")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha512_32(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()[:32]


def encode_pubkey_bincode(pub_raw32: bytes) -> bytes:
    b64 = base64.b64encode(pub_raw32)
    assert len(b64) == 44
    return struct.pack("<Q", 44) + b64


def encode_certificate_bincode(
    author_raw32: bytes,
    header_digest32: bytes,
    height: int,
    votes: list[tuple[bytes, bytes]],
) -> bytes:
    """Exact bincode encoding of primary::messages::Certificate (messages.rs:828-833)."""
    out = bytearray()
    out.extend(encode_pubkey_bincode(author_raw32))
    out.extend(header_digest32)
    out.extend(struct.pack("<Q", height))
    out.extend(struct.pack("<Q", len(votes)))
    for voter_pk, sig64 in votes:
        assert len(sig64) == 64
        out.extend(encode_pubkey_bincode(voter_pk))
        out.extend(sig64)
    return bytes(out)


def encode_header_bincode(
    author_raw32: bytes,
    height: int,
    payload_sorted: list[tuple[bytes, int]],
    parent_cert_bincode: bytes,
    header_id32: bytes,
    signature64: bytes,
) -> bytes:
    """Exact bincode encoding of primary::messages::Header in autobahn-blips (messages.rs:436-447):
    author: PublicKey, height: u64, payload: BTreeMap<Digest, WorkerId>,
    parent_cert: Certificate, id: Digest, signature: Signature,
    consensus_messages: HashMap<Digest, ConsensusRequest> (empty=0),
    num_active_instances: usize (0), special: bool (0).
    """
    out = bytearray()
    out.extend(encode_pubkey_bincode(author_raw32))
    out.extend(struct.pack("<Q", height))
    out.extend(struct.pack("<Q", len(payload_sorted)))
    for bdig32, worker_id in payload_sorted:
        out.extend(bdig32)
        out.extend(struct.pack("<I", worker_id))
    out.extend(parent_cert_bincode)
    out.extend(header_id32)
    out.extend(signature64)
    out.extend(struct.pack("<Q", 0))  # consensus_messages: empty HashMap
    out.extend(struct.pack("<Q", 0))  # num_active_instances: 0 usize
    out.extend(b"\x00")               # special: false
    return bytes(out)


def autobahn_genesis_header_digest(author_raw32: bytes) -> bytes:
    return sha512_32(author_raw32 + struct.pack("<Q", 0) + (b"\x00" * 32))


def autobahn_vote_digest(header_digest32: bytes, height: int) -> bytes:
    """Exact Vote::digest() from primary/src/messages.rs:774-785: SHA512(id[32] || height_le64[8])[..32]."""
    return sha512_32(header_digest32 + struct.pack("<Q", height))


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
    """Exact scripts/baselines/autobahn_cohort.py::request_identity: BLAKE2b-512(payload[8:])[:32]."""
    origin, seq, _ = struct.unpack_from("<QQQ", payload, 16)
    return f"{origin}:{seq}:{hashlib.blake2b(payload[8:]).digest()[:32].hex()}"


def autobahn_encode_worker_batch(txs: list[bytes]) -> tuple[bytes, str]:
    raw = struct.pack("<IQ", 0, len(txs)) + b"".join(
        struct.pack("<Q", len(tx)) + tx for tx in txs
    )
    return raw, sha512_32(raw).hex()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    v1 = json.loads((V1_DIR / "autobahn_blips_oracle.json").read_text())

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
    # Honest voters (0, 1) are active in BOTH healthy and blip_view_change_slow_path (where index 2 blips in Slot 1 View 1),
    # providing validity_threshold = f + 1 = 2 distinct committee signatures for every height-1 dissemination Certificate!
    cert_voter_indices = (0, 1)

    for height in (1, 2):
        for lane in range(4):
            seq_base = (height - 1) * 2
            txs = [
                autobahn_app_payload(lane, seq_base, 32),
                autobahn_app_payload(lane, seq_base + 1, 32),
            ]
            raw_batch, bdig_hex = autobahn_encode_worker_batch(txs)
            bdig = bytes.fromhex(bdig_hex)

            if height == 1:
                parent_dig = autobahn_genesis_header_digest(pubs[lane])
                parent_cert_votes_raw: list[tuple[bytes, bytes]] = []
                parent_cert_obj = {
                    "is_genesis": True,
                    "author": pubs[lane].hex(),
                    "header_digest": parent_dig.hex(),
                    "height": 0,
                    "vote_digest_hex": None,
                    "votes": [],
                }
            else:
                prev_hdr = headers_by_lane_height[(lane, 1)]
                parent_dig = bytes.fromhex(prev_hdr["header_id"])
                vdig = autobahn_vote_digest(parent_dig, 1)
                parent_cert_votes_raw = [
                    (pubs[vi], privs[vi].sign(vdig)) for vi in cert_voter_indices
                ]
                parent_cert_obj = {
                    "is_genesis": False,
                    "author": pubs[lane].hex(),
                    "header_digest": parent_dig.hex(),
                    "height": 1,
                    "vote_digest_hex": vdig.hex(),
                    "votes": [
                        {"voter": vk.hex(), "signature_hex": vsig.hex()}
                        for vk, vsig in parent_cert_votes_raw
                    ],
                }

            parent_cert_bin = encode_certificate_bincode(
                pubs[lane],
                parent_dig,
                0 if height == 1 else 1,
                parent_cert_votes_raw,
            )
            parent_cert_obj["bincode_hex"] = parent_cert_bin.hex()

            hdig = autobahn_header_digest(pubs[lane], height, [(bdig, 0)], parent_dig)
            sig = privs[lane].sign(hdig)
            hdr_bin = encode_header_bincode(
                pubs[lane], height, [(bdig, 0)], parent_cert_bin, hdig, sig
            )

            batches[bdig_hex] = {
                "batch_digest": bdig_hex,
                "lane_origin": lane,
                "raw_bincode_hex": raw_batch.hex(),
                "tx_payloads_hex": [tx.hex() for tx in txs],
                "request_ids": [autobahn_request_id(tx) for tx in txs],
            }
            headers_by_lane_height[(lane, height)] = {
                "slot_assigned": height,
                "height": height,
                "lane": lane,
                "author": pubs[lane].hex(),
                "parent_id": parent_dig.hex(),
                "parent_cert": parent_cert_obj,
                "header_id": hdig.hex(),
                "signature_hex": sig.hex(),
                "header_bincode_hex": hdr_bin.hex(),
                "batches": [bdig_hex],
            }

    def linearize_slot(slot_headers: list[dict], prev: dict[str, dict]) -> list[dict]:
        ordered = sorted(slot_headers, key=lambda h: (h["height"], h["author"], h["header_id"]))
        for h in ordered:
            p = prev.get(h["author"])
            if p is None:
                assert h["height"] == 1 and h["parent_id"] == genesis_by_author[h["author"]]
                assert len(h["parent_cert"]["votes"]) == 0
            else:
                assert h["height"] == p["height"] + 1 and h["parent_id"] == p["header_id"]
                assert len(h["parent_cert"]["votes"]) == 2
                vdig = autobahn_vote_digest(bytes.fromhex(p["header_id"]), p["height"])
                seen_voters = set()
                for v in h["parent_cert"]["votes"]:
                    assert v["voter"] not in seen_voters
                    seen_voters.add(v["voter"])
                    Ed25519PublicKey.from_public_bytes(bytes.fromhex(v["voter"])).verify(
                        bytes.fromhex(v["signature_hex"]), vdig
                    )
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
    v3 = dict(v1)
    v3["schema"] = 3
    v3["oracle_id"] = "autobahn-blips-phase1-oracle-v3"
    v3["supersedes_v1_and_v2_note"] = (
        "Preserves v1 (/tmp/delugi-gemini-oracles-dec4) and v2 (/tmp/delugi-gemini-oracles-dec4-v2) intact. "
        "Fixes (1) DLGCOH01 request_id to BLAKE2b-512(payload[8:])[:32] matching scripts/baselines/autobahn_cohort.py::request_identity, "
        "and (2) includes full bincode-encoded & Ed25519-signed parent_cert dissemination Certificates (f+1 = 2 distinct committee votes "
        "over Vote::digest = SHA512(header_digest || height_le64)[..32]) on all height-2 headers."
    )
    v3["deterministic_reference_histories"] = {
        "sorted_committee_public_keys_hex": [p.hex() for p in pubs],
        "genesis_header_digests_by_author_hex": genesis_by_author,
        "private_key_seeds": [f"gemini-autobahn-blips-key-{i}" for i in range(4)],
        "batches": batches,
        "headers": list(headers_by_lane_height.values()),
        "schedules": {
            "healthy_fast_path": {
                "description": "4 nodes, 2 slots, view=1 fast-path 4/4 Prepare QCs, per-author genesis parent certs at h=1, 2-vote signed parent_certs at h=2, BLAKE2b-512[..32] request IDs.",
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
                "description": "Slot 1 and Slot 2 complete in slots.jsonl at replica 1 while withheld_batch is absent; contiguous materializer emits 0 outputs (payload_blocked_headers=8) until repaired, then emits all 16 outputs.",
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
    v3["negative_controls"] = list(v1["negative_controls"]) + [
        {
            "id": "NC-ABB-5",
            "name": "height_1_zero_parent_digest_rejected_by_synchronizer",
            "input": "Height-1 Header with parent_cert.header_digest == [0u8; 32] (frozen v1)",
            "expected": "Rejected by Synchronizer::get_parent_header.",
        },
        {
            "id": "NC-ABB-6",
            "name": "height_2_unvoted_parent_cert_rejected_by_process_header",
            "input": "Height-2 Header whose parent_cert carries fewer than f+1 = 2 valid committee votes (frozen v2)",
            "expected": "Rejected by primary::core::process_header parent certificate validation.",
        },
    ]

    out_file = OUT / "autobahn_blips_oracle_v3.json"
    out_file.write_text(json.dumps(v3, indent=2, sort_keys=True) + "\n")

    gen_file = OUT / "generate_blips_v3.py"
    manifest = {
        "schema": 3,
        "suite": "delugi-gemini-phase1-autobahn-blips-oracle-v3",
        "preserved_prior_versions": [
            "/tmp/delugi-gemini-oracles-dec4/autobahn_blips_oracle.json",
            "/tmp/delugi-gemini-oracles-dec4-v2/autobahn_blips_oracle_v2.json",
        ],
        "files": {
            "autobahn_blips_oracle_v3.json": {
                "bytes": out_file.stat().st_size,
                "sha256": sha256_bytes(out_file.read_bytes()),
            },
            "generate_blips_v3.py": {
                "bytes": gen_file.stat().st_size,
                "sha256": sha256_bytes(gen_file.read_bytes()),
            },
        },
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print("Wrote", out_file, "sha256=", manifest["files"]["autobahn_blips_oracle_v3.json"]["sha256"])


if __name__ == "__main__":
    main()

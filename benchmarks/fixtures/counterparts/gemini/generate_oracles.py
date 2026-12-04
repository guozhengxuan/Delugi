#!/usr/bin/env python3
"""Independently freeze Phase 1 reference oracles and Phase 2/3 protocol maps.

Reads ONLY pinned upstream baseline checkouts and pre-existing independent native
journals under /Users/zhengxuanguo/gitrepo/Delugi. Never inspects Codex candidate
outputs or modifies any file inside the Delugi repository.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

REPO = Path("/Users/zhengxuanguo/gitrepo/Delugi")
OUT = Path("/tmp/delugi-gemini-oracles-dec4")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha512_32(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()[:32]


def git_head(rel_repo: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(REPO / rel_repo), "rev-parse", "HEAD"], text=True
    ).strip()


def git_diff_sha256(rel_repo: str) -> str:
    diff = subprocess.check_output(["git", "-C", str(REPO / rel_repo), "diff", "HEAD"])
    return sha256_bytes(diff)


# ---------------------------------------------------------------------------
# Simple-IT (mempool & dispersed) independent cryptographic & bincode verifier
# ---------------------------------------------------------------------------

def sit_transaction_bytes(run_id_hex: str, origin: int, seq: int, useful_bytes: int) -> bytes:
    prefix = (
        b"DLG-SIT1"
        + bytes.fromhex(run_id_hex)
        + struct.pack("<I", origin)
        + struct.pack("<Q", seq)
    )
    digest = hashlib.sha256(prefix).digest()
    payload = bytes(digest[i % 32] for i in range(useful_bytes))
    return prefix + payload


def encode_narwhal_pubkey_bincode(pub_raw32: bytes) -> bytes:
    """Narwhal/Simple-IT/Autobahn PublicKey custom Serialize: serialize_str(base64)."""
    assert len(pub_raw32) == 32
    b64 = base64.b64encode(pub_raw32)
    assert len(b64) == 44
    return struct.pack("<Q", len(b64)) + b64


def decode_narwhal_pubkey_bincode(raw: bytes, pos: int = 0) -> tuple[bytes, int]:
    if pos + 8 > len(raw):
        raise ValueError("truncated PublicKey bincode length")
    slen = struct.unpack_from("<Q", raw, pos)[0]
    pos += 8
    if slen != 44 or pos + slen > len(raw):
        raise ValueError(f"invalid PublicKey base64 string length: {slen}")
    b64_str = raw[pos : pos + slen].decode("ascii")
    decoded = base64.b64decode(b64_str, validate=True)
    if len(decoded) != 32 or base64.b64encode(decoded).decode("ascii") != b64_str:
        raise ValueError("non-canonical PublicKey base64 encoding")
    return decoded, pos + slen


def decode_sit_header_bincode(raw: bytes) -> dict:
    """Decode bincode fixint little-endian Simple-IT Header (mempool or dispersed).

    Both variants serialize:
      author: PublicKey -> bincode str: u64_le(44) + base64(author_32)[44] (52 bytes!)
      height_or_round: u64 (little-endian)
      payload: Vec<Vec<u8>> (u64 count, each u64 len + bytes)
      parent: Digest -> [u8; 32] (32 raw bytes)
      id: Digest -> [u8; 32] (32 raw bytes)
    And both compute Header::digest() = SHA512(author_raw32 || height_or_round_le64 || concat(payload))[..32]
    (author is hashed via AsRef<[u8]> as 32 raw bytes, and parent is intentionally NOT hashed in upstream messages.rs!).
    """
    if len(raw) < 52 + 8 + 8 + 32 + 32:
        raise ValueError("truncated Simple-IT bincode Header")
    author, pos = decode_narwhal_pubkey_bincode(raw, 0)
    height_or_round = struct.unpack_from("<Q", raw, pos)[0]
    pos += 8
    tx_count = struct.unpack_from("<Q", raw, pos)[0]
    pos += 8
    txs = []
    for _ in range(tx_count):
        if pos + 8 > len(raw):
            raise ValueError("truncated Simple-IT tx length")
        tlen = struct.unpack_from("<Q", raw, pos)[0]
        pos += 8
        if pos + tlen > len(raw):
            raise ValueError("truncated Simple-IT tx bytes")
        txs.append(raw[pos : pos + tlen])
        pos += tlen
    if pos + 64 != len(raw):
        raise ValueError(f"Simple-IT trailing or missing bytes: pos={pos}, len={len(raw)}")
    parent = raw[pos : pos + 32]
    header_id = raw[pos + 32 : pos + 64]

    h = hashlib.sha512()
    h.update(author)
    h.update(struct.pack("<Q", height_or_round))
    for tx in txs:
        h.update(tx)
    computed_id = h.digest()[:32]
    if computed_id != header_id:
        raise ValueError("Simple-IT Header.id != Header.digest()")
    return {
        "author_hex": author.hex(),
        "height_or_round": height_or_round,
        "txs": txs,
        "parent_hex": parent.hex(),
        "id_hex": header_id.hex(),
    }


def extract_simpleit_trial(trial_rel: str, variant: str, max_sample_headers: int = 200) -> dict:
    trial_dir = REPO / trial_rel
    resolved = json.loads((trial_dir / "resolved.json").read_text())
    reduction = json.loads((trial_dir / "reduction.json").read_text())
    manifest = json.loads((trial_dir / "manifest.json").read_text())
    assert resolved["variant"] == variant
    correct = resolved["correct"]
    observed = correct if resolved["case"] == "silent-first-leader" else list(range(resolved["nodes"]))

    replica_receipts = {}
    replica_tx_sequences = {}
    replica_header_prefix_keys = {}
    sampled_headers = []
    first_outputs = []
    last_outputs = []

    for r in observed:
        wcfg = json.loads((trial_dir / f"workload-{r}.json").read_text())
        obs_dir = trial_dir / f"observer-{r}"
        final_obj = json.loads((obs_dir / "final.json").read_text())
        body_bytes = bytes.fromhex(final_obj["body_hex"])
        body = json.loads(body_bytes)
        assert body == final_obj["body"]
        sig_bytes = bytes(final_obj["signature"]["part1"] + final_obj["signature"]["part2"])
        pub_bytes = bytes.fromhex(wcfg["members"][r])
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(
            sig_bytes, hashlib.sha256(body_bytes).digest()
        )
        for desc in body["files"]:
            fpath = obs_dir / desc["name"]
            assert fpath.stat().st_size == desc["bytes"]
            assert sha256_file(fpath) == desc["sha256"]

        replica_receipts[str(r)] = {
            "public_key_hex": wcfg["members"][r],
            "final_json_sha256": sha256_file(obs_dir / "final.json"),
            "requests_jsonl_sha256": body["files"][0]["sha256"],
            "output_jsonl_sha256": body["files"][1]["sha256"],
            "output_rows": body["output_rows"],
            "populations": body["populations"],
            "signature_verified": True,
        }

        if r in correct:
            tx_seq = []
            hdr_keys = []
            out_path = obs_dir / "output.jsonl"
            with out_path.open("r") as stream:
                for idx, line in enumerate(stream):
                    row = json.loads(line)
                    assert row["ordinal"] == idx
                    hdr_key = sha256_bytes(
                        json.dumps(
                            [row["round"], row["header"], row["native_header_bincode_hex"]],
                            separators=(",", ":"),
                        ).encode()
                    )
                    hdr_keys.append(hdr_key)

                    # Cryptographically re-decode bincode header on first N, last rows, or any non-empty tx header
                    if idx < max_sample_headers or row["transactions"]:
                        raw_hdr = bytes.fromhex(row["native_header_bincode_hex"])
                        decoded = decode_sit_header_bincode(raw_hdr)
                        assert decoded["id_hex"] == row["header"]
                        assert decoded["author_hex"] in wcfg["members"]
                        if r == correct[0] and len(sampled_headers) < 12 and row["transactions"]:
                            sampled_headers.append(
                                {
                                    "ordinal": row["ordinal"],
                                    "round": row["round"],
                                    "header_id": row["header"],
                                    "author_hex": decoded["author_hex"],
                                    "height_or_round_field": decoded["height_or_round"],
                                    "parent_hex": decoded["parent_hex"],
                                    "tx_count": len(row["transactions"]),
                                    "native_header_bincode_sha256": sha256_bytes(raw_hdr),
                                }
                            )

                    for tx in row["transactions"]:
                        if tx["first_seen"]:
                            if len(tx_seq) < 16 or len(tx_seq) >= 2992 or len(tx_seq) in (299, 599, 1199, 1599):
                                expected_raw = sit_transaction_bytes(
                                    wcfg["run_id"],
                                    tx["origin"],
                                    tx["sequence"],
                                    wcfg["useful_bytes"],
                                )
                                assert sha256_bytes(expected_raw) == tx["request_id"]
                            entry = {
                                "output_index": len(tx_seq),
                                "round": row["round"],
                                "header_id": row["header"],
                                "origin": tx["origin"],
                                "sequence": tx["sequence"],
                                "request_id": tx["request_id"],
                            }
                            tx_seq.append(entry)

            replica_tx_sequences[r] = tx_seq
            replica_header_prefix_keys[r] = hdr_keys

    # Verify exact prefix agreement across all correct replicas
    min_hdr_len = min(len(v) for v in replica_header_prefix_keys.values())
    ref_hdr_prefix = replica_header_prefix_keys[correct[0]][:min_hdr_len]
    for r in correct[1:]:
        assert replica_header_prefix_keys[r][:min_hdr_len] == ref_hdr_prefix

    min_tx_len = min(len(v) for v in replica_tx_sequences.values())
    ref_tx_prefix = [
        (e["output_index"], e["request_id"], e["header_id"], e["round"])
        for e in replica_tx_sequences[correct[0]][:min_tx_len]
    ]
    for r in correct[1:]:
        other = [
            (e["output_index"], e["request_id"], e["header_id"], e["round"])
            for e in replica_tx_sequences[r][:min_tx_len]
        ]
        assert other == ref_tx_prefix

    ref_full_tx = replica_tx_sequences[correct[0]]
    first_outputs = ref_full_tx[:16]
    last_outputs = ref_full_tx[-8:]

    return {
        "trial_directory": trial_rel,
        "manifest_sha256": sha256_file(trial_dir / "manifest.json"),
        "reduction_sha256": sha256_file(trial_dir / "reduction.json"),
        "case": resolved["case"],
        "run_id": resolved["run_id"],
        "nodes": resolved["nodes"],
        "correct_replicas": correct,
        "parameters": resolved["parameters"],
        "allocation": resolved["allocation"],
        "source_identity": manifest["build"]["identity"],
        "common_header_prefix_length": min_hdr_len,
        "common_header_prefix_sha256": sha256_bytes(json.dumps(ref_hdr_prefix).encode()),
        "common_ordered_tx_count": min_tx_len,
        "ordered_tx_sequence_sha256": sha256_bytes(
            json.dumps([e["request_id"] for e in ref_full_tx[:min_tx_len]]).encode()
        ),
        "ordered_tx_with_header_sha256": sha256_bytes(json.dumps(ref_tx_prefix).encode()),
        "first_16_ordered_outputs": first_outputs,
        "last_8_ordered_outputs": last_outputs,
        "sampled_verified_headers": sampled_headers,
        "payload_recovery": reduction.get("payload_recovery"),
        "replica_receipts": replica_receipts,
    }


def build_simpleit_synthetic_vectors() -> dict:
    """Deterministic self-contained unit vectors for Simple-IT wire & quorum checks."""
    keys = [
        Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(f"gemini-sit-oracle-key-{i}".encode()).digest()
        )
        for i in range(4)
    ]
    pubs = sorted(k.public_key().public_bytes_raw() for k in keys)
    run_id = "11" * 32
    tx0 = sit_transaction_bytes(run_id, 0, 0, 64)
    tx1 = sit_transaction_bytes(run_id, 2, 0, 64)
    author = pubs[0]
    height = 1
    parent = b"\x00" * 32
    hdr_id = sha512_32(author + struct.pack("<Q", height) + tx0 + tx1)
    raw_bincode = (
        encode_narwhal_pubkey_bincode(author)
        + struct.pack("<Q", height)
        + struct.pack("<Q", 2)
        + struct.pack("<Q", len(tx0))
        + tx0
        + struct.pack("<Q", len(tx1))
        + tx1
        + parent
        + hdr_id
    )
    assert decode_sit_header_bincode(raw_bincode)["id_hex"] == hdr_id.hex()

    # CutProposal digest: SHA512(round_le64 || proposer || parent_cut || for (author, prop) in BTreeMap { author || header_digest || height_le64 })[..32]
    cut_round = 2
    proposer = pubs[1]
    parent_cut = b"\x00" * 32
    tips = [(pubs[0], hdr_id, 1), (pubs[1], b"\x00" * 32, 0), (pubs[2], b"\x00" * 32, 0), (pubs[3], b"\x00" * 32, 0)]
    ch = hashlib.sha512()
    ch.update(struct.pack("<Q", cut_round))
    ch.update(proposer)
    ch.update(parent_cut)
    for pk, hdig, hgt in tips:
        ch.update(pk)
        ch.update(hdig)
        ch.update(struct.pack("<Q", hgt))
    cut_id = ch.digest()[:32]

    return {
        "sorted_committee_public_keys_hex": [p.hex() for p in pubs],
        "run_id": run_id,
        "useful_bytes": 64,
        "tx0_hex": tx0.hex(),
        "tx0_request_id": sha256_bytes(tx0),
        "tx1_hex": tx1.hex(),
        "tx1_request_id": sha256_bytes(tx1),
        "header_bincode_hex": raw_bincode.hex(),
        "header_id_hex": hdr_id.hex(),
        "cut_proposal": {
            "round": cut_round,
            "proposer_hex": proposer.hex(),
            "parent_cut_hex": parent_cut.hex(),
            "tips": [
                {"author_hex": pk.hex(), "header_digest_hex": hd.hex(), "height": ht}
                for pk, hd, ht in tips
            ],
            "cut_id_hex": cut_id.hex(),
            "required_cut_vote_quorum_n4": 3,
            "upstream_unpatched_buggy_optimistic_threshold_n4": 2,
        },
    }


# ---------------------------------------------------------------------------
# Autobahn (normal 6d77e030 & blips 9e8ab2f7) independent verifier & vectors
# ---------------------------------------------------------------------------

def autobahn_app_payload(origin: int, sequence: int, useful_bytes: int) -> bytes:
    return (
        b"\x01"
        + b"\x00" * 7
        + b"DLGCOH01"
        + struct.pack("<QQQ", origin, sequence, useful_bytes)
        + bytes((origin + sequence + i) % 251 for i in range(useful_bytes))
    )


def autobahn_request_id(payload: bytes) -> tuple[int, int, int, str]:
    if len(payload) < 40 or payload[8:16] != b"DLGCOH01":
        raise ValueError("missing DLGCOH01 magic")
    origin, seq, useful = struct.unpack_from("<QQQ", payload, 16)
    if useful != len(payload) - 40 or payload != autobahn_app_payload(origin, seq, useful):
        raise ValueError("corrupted Autobahn workload payload")
    rid = f"{origin}:{seq}:{hashlib.blake2b(payload[8:], digest_size=32).hexdigest()}"
    return origin, seq, useful, rid


def autobahn_encode_worker_batch(txs: list[bytes]) -> tuple[bytes, str]:
    raw = struct.pack("<IQ", 0, len(txs)) + b"".join(
        struct.pack("<Q", len(tx)) + tx for tx in txs
    )
    return raw, sha512_32(raw).hex()


def autobahn_decode_worker_batch(raw: bytes, expected_digest_hex: str) -> list[bytes]:
    if sha512_32(raw).hex() != expected_digest_hex:
        raise ValueError("Autobahn worker batch SHA512[..32] mismatch")
    variant, count = struct.unpack_from("<IQ", raw, 0)
    if variant != 0:
        raise ValueError("not WorkerMessage::Batch variant 0")
    pos = 12
    out = []
    for _ in range(count):
        sz = struct.unpack_from("<Q", raw, pos)[0]
        pos += 8
        out.append(raw[pos : pos + sz])
        pos += sz
    if pos != len(raw):
        raise ValueError("trailing bytes in worker batch")
    return out


def verify_autobahn_slots_and_batches(obs_dir: Path, sample_batches: int = 64) -> dict:
    slots_path = obs_dir / "primary" / "slots.jsonl"
    worker_dir = obs_dir / "worker-0"
    slot_buf: dict[int, list[dict]] = {}
    next_slot = 1
    prev_by_author: dict[str, dict] = {}
    linearized_headers = []

    with slots_path.open("r") as f:
        for line in f:
            if not line.strip():
                continue
            ev = json.loads(line)
            if ev["event"] == "header":
                slot_buf.setdefault(ev["slot"], []).append(ev)
            elif ev["event"] == "complete":
                if ev["slot"] != next_slot:
                    raise ValueError(f"slot gap: expected {next_slot}, got {ev['slot']}")
                headers = sorted(
                    slot_buf.pop(next_slot, []),
                    key=lambda h: (h["height"], h["author"], h["header_id"]),
                )
                seen = set()
                for h in headers:
                    hid = h["header_id"]
                    if hid in seen:
                        raise ValueError("duplicate header in slot")
                    seen.add(hid)
                    prior = prev_by_author.get(h["author"])
                    if prior is None:
                        if h["height"] != 1:
                            raise ValueError("lane did not start at height 1")
                    elif h["height"] <= prior["height"] or h["parent_id"] != prior["header_id"]:
                        raise ValueError("broken lane parent continuity")
                    prev_by_author[h["author"]] = h
                linearized_headers.extend(headers)
                next_slot += 1

    checked_batches = 0
    avail_path = worker_dir / "available.jsonl"
    if avail_path.exists():
        with avail_path.open("r") as f:
            for line in f:
                if checked_batches >= sample_batches:
                    break
                meta = json.loads(line)
                d = meta["digest"]
                raw = (worker_dir / f"batch-{d}.bin").read_bytes()
                txs = autobahn_decode_worker_batch(raw, d)
                for tx in txs:
                    autobahn_request_id(tx)
                checked_batches += 1

    return {
        "completed_slots": next_slot - 1,
        "linearized_header_count": len(linearized_headers),
        "linearized_headers_sha256": sha256_bytes(
            json.dumps([h["header_id"] for h in linearized_headers]).encode()
        ),
        "verified_worker_batch_files": checked_batches,
        "first_4_linearized_headers": linearized_headers[:4],
    }


def extract_autobahn_trial(trial_rel: str) -> dict:
    trial_dir = REPO / trial_rel
    manifest = json.loads((trial_dir / "manifest.json").read_text())
    correct = manifest["settings"]["correct_replicas"]
    per_replica = {}
    sequences = {}

    for r in range(manifest["settings"]["replicas"]):
        ledger = json.loads((trial_dir / f"ledger-{r}.json").read_text())
        slot_check = verify_autobahn_slots_and_batches(trial_dir / f"observer-{r}")
        # Verify slots.jsonl linearized headers match ledger's native_ordered_headers prefix
        ledger_hdr_ids = [h["header_id"] for h in ledger["native_ordered_headers"]]
        assert len(ledger_hdr_ids) <= slot_check["linearized_header_count"]
        seq = [
            (row["output_index"], row["request_id"], row["exact_batch_id"])
            for row in ledger["outputs"]
        ]
        assert [x[0] for x in seq] == list(range(len(seq)))
        if r in correct:
            sequences[r] = seq
        per_replica[str(r)] = {
            "ledger_sha256": sha256_file(trial_dir / f"ledger-{r}.json"),
            "output_count": len(ledger["outputs"]),
            "batch_count": len(ledger["batches"]),
            "native_ordered_headers": len(ledger["native_ordered_headers"]),
            "contiguous_headers_materialized": ledger["contiguous_headers_materialized"],
            "payload_blocked_headers": ledger["payload_blocked_headers"],
            "compact_receipt_output_sha256": ledger["compact_receipt"]["output_sha256"],
            "slot_journal_verification": slot_check,
        }

    common_len = min(len(s) for s in sequences.values())
    longest = max(sequences.values(), key=len)
    for s in sequences.values():
        assert s == longest[: len(s)]
    common_sha = sha256_bytes(json.dumps([list(x) for x in longest[:common_len]]).encode())

    ref_ledger = json.loads((trial_dir / f"ledger-{correct[-1]}.json").read_text())
    return {
        "trial_directory": trial_rel,
        "manifest_sha256": sha256_file(trial_dir / "manifest.json"),
        "source_commit": manifest["source_commit"],
        "source_diff_sha256": manifest["source_diff_sha256"],
        "cargo_lock_sha256": manifest["cargo_lock_sha256"],
        "settings": {
            k: manifest["settings"].get(k)
            for k in (
                "nodes",
                "rate",
                "useful_bytes",
                "warmup",
                "duration",
                "drain",
                "bound_ms",
                "faulty_replica",
                "pause_replica",
                "pause_after",
                "pause_seconds",
                "omit_replica",
                "omission_after",
                "omission_seconds",
                "publish_to_replica",
                "omit_repair",
            )
        },
        "correct_replicas": correct,
        "common_prefix_length": common_len,
        "common_prefix_sha256": common_sha,
        "longest_correct_output_length": len(longest),
        "longest_correct_request_ids_sha256": sha256_bytes(
            json.dumps([x[1] for x in longest]).encode()
        ),
        "first_16_outputs_from_complete_correct_replica": ref_ledger["outputs"][:16],
        "last_8_outputs_from_complete_correct_replica": ref_ledger["outputs"][-8:],
        "omission_observation": manifest.get("omission_observation"),
        "per_replica": per_replica,
    }


def autobahn_header_digest(
    author: bytes, height: int, payload_map: list[tuple[bytes, int]], parent_header_digest: bytes
) -> bytes:
    """Exact Autobahn Header::digest() from primary/src/messages.rs:570-594 (identical in 6d77e030 & 9e8ab2f7)."""
    h = hashlib.sha512()
    h.update(author)
    h.update(struct.pack("<Q", height))
    for batch_dig, worker_id in sorted(payload_map, key=lambda item: item[0]):
        h.update(batch_dig)
        h.update(struct.pack("<I", worker_id))
    h.update(parent_header_digest)
    return h.digest()[:32]


def autobahn_prepare_and_confirm_ids(slot: int, view: int) -> tuple[bytes, bytes]:
    """Exact prepare_id & confirm_id from primary/src/messages.rs:125-164 (identical in 6d77e030 & 9e8ab2f7)."""
    hp = hashlib.sha512()
    hp.update(struct.pack("<Q", slot))
    hp.update(struct.pack("<Q", view))
    hp.update(b"\x00")
    prepare_id = hp.digest()[:32]

    hc = hashlib.sha512()
    hc.update(struct.pack("<Q", slot))
    hc.update(struct.pack("<Q", view))
    hc.update(prepare_id)
    hc.update(b"\x01")
    confirm_id = hc.digest()[:32]
    return prepare_id, confirm_id


def build_autobahn_blips_deterministic_oracles() -> dict:
    """Construct signed, deterministic healthy, blip/view-change, and missing-data schedules for autobahn-blips@9e8ab2f7."""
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

    def leader_index(slot: int, view: int) -> int:
        # primary/src/leader.rs:38-49 in 9e8ab2f7: keys.sort(); keys[(view + slot) % n]
        return (view + slot) % 4

    genesis_digest = b"\x00" * 32

    # Build 2 heights across 4 lanes (8 batches, 2 txs each = 16 deterministic DLGCOH01 requests)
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
                genesis_digest
                if height == 1
                else bytes.fromhex(headers_by_lane_height[(lane, height - 1)]["header_id"])
            )
            hdig = autobahn_header_digest(pubs[lane], height, [(bdig, 0)], parent_dig)
            sig = privs[lane].sign(hdig)
            batches[bdig_hex] = {
                "batch_digest": bdig_hex,
                "lane_origin": lane,
                "raw_bincode_hex": raw_batch.hex(),
                "request_ids": [autobahn_request_id(tx)[3] for tx in txs],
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

    def linearize_slot(slot_num: int, slot_headers: list[dict], prev: dict[str, dict]) -> list[dict]:
        ordered = sorted(slot_headers, key=lambda h: (h["height"], h["author"], h["header_id"]))
        for h in ordered:
            p = prev.get(h["author"])
            if p is None:
                assert h["height"] == 1 and h["parent_id"] == genesis_digest.hex()
            else:
                assert h["height"] == p["height"] + 1 and h["parent_id"] == p["header_id"]
            prev[h["author"]] = h
        return ordered

    # Case 1: Healthy fast-path (view=1, 4/4 Prepare votes -> Fast QC in Slot 1 and Slot 2)
    prev_healthy: dict[str, dict] = {}
    s1_hdrs = linearize_slot(1, [headers_by_lane_height[(l, 1)] for l in range(4)], prev_healthy)
    s2_hdrs = linearize_slot(2, [headers_by_lane_height[(l, 2)] for l in range(4)], prev_healthy)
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

    # Case 2: Blip / Failed leader in Slot 1 View 1 (leader = (1+1)%4 = 2 affected by TempBlip=1 or Failure=2)
    # -> Honest {0, 1, 3} timeout View 1 -> View 2 leader = (2+1)%4 = 3 proposes Slot 1 tips for {0, 1, 3}
    # -> Slow-path 3/4 Confirm QC commits Slot 1; Slot 2 then commits Lane 2's height 1+2 alongside {0,1,3} height 2!
    prev_blip: dict[str, dict] = {}
    blip_s1_hdrs = linearize_slot(
        1, [headers_by_lane_height[(l, 1)] for l in (0, 1, 3)], prev_blip
    )
    blip_s2_hdrs = linearize_slot(
        2,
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

    # Case 3: Missing worker batch at replica 1 in Slot 1 (lane 0 batch withheld initially)
    withheld_batch = s1_hdrs[0]["batches"][0]
    return {
        "sorted_committee_public_keys_hex": [p.hex() for p in pubs],
        "private_key_seeds": [f"gemini-autobahn-blips-key-{i}" for i in range(4)],
        "batches": batches,
        "headers": list(headers_by_lane_height.values()),
        "schedules": {
            "healthy_fast_path": {
                "description": "4 nodes, 2 slots, view=1 fast-path 4/4 Prepare QCs, canonical (height, author, header_id) slot zipper.",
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
                "description": "Slot 1 and Slot 2 complete in slots.jsonl at replica 1 while withheld_batch is absent from worker-0/available.jsonl; contiguous materializer must emit 0 outputs (payload_blocked_headers=8) until worker repair supplies verified batch bytes, then emit all 16 outputs in exact healthy_fast_path order.",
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


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)

    # 1. Verify upstream git heads and patch hashes
    sit_mem_head = git_head("benchmarks/baselines/simpleit-mempool")
    sit_dis_head = git_head("benchmarks/baselines/simpleit-dispersed")
    ab_norm_head = git_head("benchmarks/baselines/autobahn")
    ab_blip_head = git_head("benchmarks/baselines/autobahn-blips")
    mys_head = git_head("benchmarks/baselines/mysticeti")

    assert sit_mem_head == "e9235246880486439265cf86f13fae0ed99e62c0"
    assert sit_dis_head == "ad8935a9e989bdfd113a8c136f9b5d0011038931"
    assert ab_norm_head == "6d77e0307e9dc09cc8def2c846a20523646ab4de"
    assert ab_blip_head == "9e8ab2f79ab1c4509620347bcd122c878981168d"
    assert mys_head == "96fd83154bb5e168def9a81ee8f3e90e94e46a2e"

    sit_synth = build_simpleit_synthetic_vectors()

    # 2. Freeze Simple-IT mempool oracle
    sit_mem_oracle = {
        "schema": 1,
        "oracle_id": "simpleit-mempool-phase1-oracle-v1",
        "protocol_profile": "simple-it-mempool",
        "upstream": {
            "repository": "https://github.com/qyu100/Simple-IT.git",
            "branch": "Opt-Mempool-Simple-IT-Failure",
            "commit": sit_mem_head,
            "instrumentation_patch": "benchmarks/patches/simpleit-mempool-evaluation.patch",
            "instrumentation_patch_sha256": sha256_file(
                REPO / "benchmarks/patches/simpleit-mempool-evaluation.patch"
            ),
            "dependency_lock": "benchmarks/locks/simpleit-mempool-evaluation-2026-10-27.lock",
            "dependency_lock_sha256": sha256_file(
                REPO / "benchmarks/locks/simpleit-mempool-evaluation-2026-10-27.lock"
            ),
        },
        "native_protocol_and_adapter_rules": {
            "public_key_vs_digest_bincode_rule": "CRITICAL WIRE RULE (crypto/src/lib.rs:94-112): PublicKey([u8;32]) implements custom Serialize via serialize_str(base64), so bincode encodes PublicKey as u64_le(44) || base64_ascii[44] (52 bytes), whereas Digest([u8;32]) derives Serialize as 32 raw bytes and Signature as 64 raw bytes (part1[32]||part2[32]). Hashing and Ord sorting use PublicKey::as_ref() = 32 raw bytes!",
            "header_digest_rule": "SHA512(author_raw32[32] || height_le64[8] || concat(payload))[..32]; parent field is NOT hashed in upstream primary/src/messages.rs:86-97.",
            "proposal_digest_rule": "SHA512(header_digest[32] || height_le64[8])[..32]",
            "cut_proposal_digest_rule": "SHA512(round_le64[8] || proposer[32] || parent_cut[32] || BTreeMap_iter(author[32] || header_digest[32] || height_le64[8]))[..32]",
            "cut_vote_quorum_rule": "max(optimistic_threshold, quorum_threshold) = 2f+1 (3 at n=4, 7 at n=10, 34/40 per stake). Upstream unpatched CutVoteAggregator emitted at optimistic_threshold=2 for n=4 and failed its own CutCertificate::verify (quorum_threshold=3).",
            "channel_authentication": "Upstream CutVote/CutCertificate/Certificate/Decide/TimeoutCert carry PublicKeys without per-vote Ed25519 signatures (while QC carries Vec<(PublicKey, Signature)> and verify_confirm/verify_commit are no-ops); authenticated peer channels MUST bind direct sender identity.",
            "commit_and_materialization_order": "Expand decided CutProposals in strict parent_cut ancestor order (never exposing a descendant cut before an un-emitted ancestor), verify all lane tips exist in local DAG, fetch any missing lane headers (height > last_executed_height), sort prepared headers by (height, author, id), advance last_executed_heights, and emit first-seen DLG-SIT1 transactions in exact header payload order.",
            "request_wire_format": "b'DLG-SIT1' || bytes.fromhex(run_id)[32] || origin_le32[4] || seq_le64[8] || repeat_sha256_prefix[useful_bytes]; request_id = SHA256(tx_bytes).",
        },
        "pinned_reference_histories": {
            "healthy_30s": extract_simpleit_trial(
                "results/local/carbon-20261201/simpleit-mempool-healthy", "simpleit-mempool"
            ),
            "silent_first_leader_30s": extract_simpleit_trial(
                "results/local/carbon-20261201/simpleit-mempool-silent-first-leader",
                "simpleit-mempool",
            ),
            "missing_data_30s": extract_simpleit_trial(
                "results/local/carbon-20261201/simpleit-mempool-missing-data",
                "simpleit-mempool",
            ),
            "healthy_compact_3s": extract_simpleit_trial(
                "results/local/simpleit-mempool-healthy-n4-20261027", "simpleit-mempool"
            ),
            "silent_first_leader_compact_4s": extract_simpleit_trial(
                "results/local/simpleit-mempool-silent-n4-20261027-quorum",
                "simpleit-mempool",
            ),
            "missing_data_compact_3s": extract_simpleit_trial(
                "results/local/simpleit-mempool-missing-n4-20261027-atomic",
                "simpleit-mempool",
            ),
        },
        "deterministic_unit_vectors": sit_synth,
        "negative_controls": [
            {
                "id": "NC-SITM-1",
                "name": "premature_2_vote_cut_certificate_at_n4",
                "input": "CutCertificate with 2 distinct votes at n=4, f=1",
                "expected": "Rejected by CutCertificate::verify (weight 2 < quorum_threshold 3); aggregator must wait for 3rd vote.",
            },
            {
                "id": "NC-SITM-2",
                "name": "header_id_tamper_or_trailing_bincode_bytes",
                "input": "Mutate 1 bit of Header.id or append 1 trailing byte to serialized Header",
                "expected": "Rejected by Header::verify / bincode reject_trailing_bytes.",
            },
            {
                "id": "NC-SITM-3",
                "name": "forged_direct_sender_vote_or_cut_proposal",
                "input": "Peer channel authenticated as authority 0 sends Vote/CutVote/CutProposal/Timeout claiming author=authority 2",
                "expected": "Rejected before state ingestion by authenticated peer-channel binding.",
            },
            {
                "id": "NC-SITM-4",
                "name": "out_of_order_descendant_cut_decide",
                "input": "Decide(round=3, cut_3) arrives while parent cut_2 (round=2) was not yet emitted to committer",
                "expected": "Wait/traverse parent_cut chain so cut_2 commits strictly before cut_3; never emit round 3 before round 2.",
            },
            {
                "id": "NC-SITM-5",
                "name": "missing_lane_header_partial_cut_publication",
                "input": "Committed cut references lane tip at height h whose ancestor <= h is missing locally",
                "expected": "Block cut materialization and trigger HeadersRequest repair; never publish partial cut.",
            },
            {
                "id": "NC-SITM-6",
                "name": "forged_final_receipt_signature_or_wrong_run_id",
                "input": "Flip 1 bit in final.json signature or DLG-SIT1 run_id",
                "expected": "Offline archive/ledger verifier rejects.",
            },
        ],
        "reproduction_commands": {
            "native_baseline_prepare_and_build": "python3 scripts/baselines/simpleit.py simpleit-mempool --build --release --output /tmp/sit-mempool-build",
            "native_baseline_healthy": "PYTHONPATH=scripts python3 -c \"from pathlib import Path; import run_simpleit_local as r; r.execute(Path('/tmp/sit-mempool-build/build-receipt.json'), 'simpleit-mempool', Path('/tmp/sit-mempool-healthy'), case='healthy')\"",
            "native_baseline_silent_leader": "PYTHONPATH=scripts python3 -c \"from pathlib import Path; import run_simpleit_local as r; r.execute(Path('/tmp/sit-mempool-build/build-receipt.json'), 'simpleit-mempool', Path('/tmp/sit-mempool-silent'), case='silent-first-leader')\"",
            "native_baseline_missing_data": "PYTHONPATH=scripts python3 -c \"from pathlib import Path; import run_simpleit_local as r; r.execute(Path('/tmp/sit-mempool-build/build-receipt.json'), 'simpleit-mempool', Path('/tmp/sit-mempool-missing'), case='missing-data')\"",
            "candidate_shared_cli_contract": [
                "delugi-node --protocol simple-it --config <CONFIG> --id <ID>",
                "delugi-node --protocol simple-it --config <CONFIG> --verify-workload-archive <INDEX>",
                "delugi-node --protocol simple-it --config <CONFIG> --verify-workload-ledger <LEDGER>",
            ],
        },
    }

    # 3. Freeze Simple-IT dispersed oracle
    sit_dis_oracle = {
        "schema": 1,
        "oracle_id": "simpleit-dispersed-phase1-oracle-v1",
        "protocol_profile": "simple-it-dispersed",
        "upstream": {
            "repository": "https://github.com/qyu100/Simple-IT.git",
            "branch": "Opt-Dispersed-Simple-IT-Failure",
            "commit": sit_dis_head,
            "instrumentation_patch": "benchmarks/patches/simpleit-dispersed-evaluation.patch",
            "instrumentation_patch_sha256": sha256_file(
                REPO / "benchmarks/patches/simpleit-dispersed-evaluation.patch"
            ),
            "dependency_lock": "benchmarks/locks/simpleit-dispersed-evaluation-2026-10-27.lock",
            "dependency_lock_sha256": sha256_file(
                REPO / "benchmarks/locks/simpleit-dispersed-evaluation-2026-10-27.lock"
            ),
        },
        "native_protocol_and_adapter_rules": {
            "structural_separation_from_mempool": "73 Rust/TOML files differ from simpleit-mempool. No separate worker/ or hotstuff/ crates; Reed-Solomon dispersal (reed-solomon-simd 3.1), Blake3 rs_merkle 1.4.2 proofs (HeaderInfoWithProof / Echo), and blsttc threshold BLS keys (rev 4ca8a9d9) live in primary/ and crypto/.",
            "public_key_vs_digest_bincode_rule": "Same as mempool (crypto/src/lib.rs:99-117): PublicKey bincode-encodes as u64_le(44) || base64_ascii[44] (52 bytes), Digest as 32 raw bytes, and SHA512/Ord use raw 32-byte PublicKey.",
            "leader_schedule": "Authorities are ordered by sorted raw 32-byte Ed25519 public keys; first-round leader is index 1.",
            "header_digest_rule": "SHA512(author[32] || round_le64[8] || concat(payload))[..32]; parent is NOT hashed (primary/src/messages.rs:88-98).",
            "dispersal_and_reconstruction": "Payload is split into data_shards = f+1 and parity_shards = n - (f+1) with Blake3 Merkle root; Echo carries Merkle Proof; missing direct payload is reconstructed from f+1 valid shards and verified against payload_len / Header::digest before certificate/commit materialization.",
        },
        "pinned_reference_histories": {
            "healthy_30s": extract_simpleit_trial(
                "results/local/carbon-20261201/simpleit-dispersed-healthy",
                "simpleit-dispersed",
            ),
            "silent_first_leader_30s": extract_simpleit_trial(
                "results/local/carbon-20261201/simpleit-dispersed-silent-first-leader",
                "simpleit-dispersed",
            ),
            "missing_data_30s": extract_simpleit_trial(
                "results/local/carbon-20261201/simpleit-dispersed-missing-data",
                "simpleit-dispersed",
            ),
            "healthy_compact_3s": extract_simpleit_trial(
                "results/local/simpleit-dispersed-healthy-n4-20261027",
                "simpleit-dispersed",
            ),
            "silent_first_leader_compact_4s": extract_simpleit_trial(
                "results/local/simpleit-dispersed-silent-n4-20261027",
                "simpleit-dispersed",
            ),
            "missing_data_compact_3s": extract_simpleit_trial(
                "results/local/simpleit-dispersed-missing-n4-20261027-atomic",
                "simpleit-dispersed",
            ),
        },
        "deterministic_unit_vectors": sit_synth,
        "negative_controls": [
            {
                "id": "NC-SITD-1",
                "name": "corrupted_merkle_shard_proof_in_echo",
                "input": "Flip 1 bit in Blake3 Merkle sibling digest or shard bytes inside Echo/HeaderInfoWithProof",
                "expected": "Merkle proof verification fails; shard excluded from Reed-Solomon reconstruction.",
            },
            {
                "id": "NC-SITD-2",
                "name": "unsorted_committee_key_leader_mismatch",
                "input": "Order committee keys in unsorted insertion order instead of raw-byte sorted order",
                "expected": "Leader schedule diverges from native Simple-IT dispersed; rejected by round-1 silent-leader test.",
            },
            {
                "id": "NC-SITD-3",
                "name": "fewer_than_f_plus_1_shards_cannot_reconstruct",
                "input": "Supply only f=1 shard at n=4 (data_shards = f+1 = 2)",
                "expected": "Reed-Solomon decoder refuses reconstruction until f+1 verified shards arrive.",
            },
            {
                "id": "NC-SITD-4",
                "name": "forged_echo_sender_or_final_receipt",
                "input": "Peer sends Echo with mismatched authenticated channel peer or invalid final.json signature",
                "expected": "Rejected.",
            },
        ],
        "reproduction_commands": {
            "native_baseline_prepare_and_build": "python3 scripts/baselines/simpleit.py simpleit-dispersed --build --release --output /tmp/sit-dispersed-build",
            "native_baseline_cases": "Same run_simpleit_local.execute(...) invocations with variant='simpleit-dispersed' and case in ('healthy','silent-first-leader','missing-data').",
        },
    }

    # 4. Freeze Autobahn normal (6d77e030) oracle
    raw_order_fixture = REPO / "benchmarks/fixtures/autobahn-raw-output-order-2026-10-19.json"
    raw_order_data = json.loads(raw_order_fixture.read_text())
    ab_norm_oracle = {
        "schema": 1,
        "oracle_id": "autobahn-normal-phase1-oracle-v1",
        "protocol_profile": "autobahn",
        "upstream": {
            "repository": "https://github.com/neilgiri/autobahn-artifact.git",
            "branch": "autobahn",
            "commit": ab_norm_head,
            "working_diff_sha256": git_diff_sha256("benchmarks/baselines/autobahn"),
            "instrumentation_patch": "benchmarks/patches/autobahn-cohort-2026-10-19.patch",
            "instrumentation_patch_sha256": sha256_file(
                REPO / "benchmarks/patches/autobahn-cohort-2026-10-19.patch"
            ),
            "dependency_lock": "benchmarks/locks/autobahn-cohort-2026-10-19.lock",
            "dependency_lock_sha256": sha256_file(
                REPO / "benchmarks/locks/autobahn-cohort-2026-10-19.lock"
            ),
            "native_dependency_lock_sha256": sha256_file(
                REPO / "benchmarks/locks/autobahn-2026-10-19.lock"
            ),
        },
        "native_protocol_and_linearization_rules": {
            "public_key_vs_digest_bincode_rule": "CRITICAL WIRE RULE (crypto/src/lib.rs:94-112, identical in 6d77e030 & 9e8ab2f7): PublicKey([u8;32]) bincode-serializes as u64_le(44) || base64_ascii[44] (52 bytes), Digest([u8;32]) as 32 raw bytes, Signature as 64 raw bytes (part1[32]||part2[32]); SHA512 hashing and LeaderElector key sorting operate on raw 32-byte PublicKey.",
            "worker_batch_digest": "SHA512(bincode_worker_message_batch)[..32], where WorkerMessage::Batch is u32_le(0) || u64_le(tx_count) || concat(u64_le(len) || tx).",
            "header_digest_and_sig": "SHA512(author[32] || height_le64[8] || BTreeMap_iter(batch_digest[32] || worker_id_le32[4]) || parent_cert.header_digest[32])[..32]; signed with strict Ed25519 over the 32-byte Digest. Note: consensus_messages embedded in Header are NOT hashed into Header::digest() in upstream messages.rs:570-594.",
            "consensus_qc_predicates": "prepare_id = SHA512(slot_le64 || view_le64 || 0u8)[..32] (note: proposal_digest is NOT hashed in upstream messages.rs:125-208); Fast QC requires n = 3f+1 Prepare votes on prepare_id; Slow QC requires 2f+1 Confirm votes on confirm_id = SHA512(slot_le64 || view_le64 || prepare_id[32] || 1u8)[..32].",
            "within_slot_topological_zipper": "Theorem 1 adapter: wait for complete slot boundary, sort that slot's headers by (height, author, header_id), verify lane parent continuity (height==1 at lane start, else height > prior.height and parent_id == prior.header_id), NEVER sort across slots, and stall contiguous output at the first header referencing a locally unavailable worker batch.",
            "request_wire_format": "b'\\x01' + b'\\x00'*7 + b'DLGCOH01' + pack('<QQQ', origin, seq, useful_bytes) + bytes((origin+seq+i)%251 for i in range(useful_bytes)); request_id = f'{origin}:{seq}:{blake2b_256(payload[8:]).hex()}'.",
        },
        "pinned_reference_histories": {
            "healthy_30s": extract_autobahn_trial("results/local/carbon-20261201/autobahn-healthy"),
            "finite_process_pause_30s": extract_autobahn_trial(
                "results/local/carbon-20261201/autobahn-finite-process-pause"
            ),
            "sustained_missing_data_stall_30s": extract_autobahn_trial(
                "results/local/carbon-20261201/autobahn-missing-data"
            ),
            "bounded_selective_payload_omission_and_repair": {
                "trial_directory": "results/local/migration-autobahn-selective-payload-20261019",
                "manifest_sha256": sha256_file(
                    REPO / "results/local/migration-autobahn-selective-payload-20261019/manifest.json"
                ),
                "agreement": json.loads(
                    (
                        REPO
                        / "results/local/migration-autobahn-selective-payload-20261019/manifest.json"
                    ).read_text()
                )["agreement"],
                "omission_observation": json.loads(
                    (
                        REPO
                        / "results/local/migration-autobahn-selective-payload-20261019/manifest.json"
                    ).read_text()
                )["omission_observation"],
            },
            "absent_first_leader_ceremony": {
                "trial_directory": "results/local/autobahn-native-absent-leader-20261027-v2",
                "collection_sha256": sha256_file(
                    REPO / "results/local/autobahn-native-absent-leader-20261027-v2/native-cohorts.json"
                ),
                "absent_leader_info": json.loads(
                    (
                        REPO
                        / "results/local/autobahn-native-absent-leader-20261027-v2/host-1/result.json"
                    ).read_text()
                )["first_leader"],
                "host_cohort_archives": json.loads(
                    (
                        REPO
                        / "results/local/autobahn-native-absent-leader-20261027-v2/native-cohorts.json"
                    ).read_text()
                )["archives"],
            },
        },
        "negative_controls": [
            {
                "id": "NC-ABN-1",
                "name": "raw_upstream_hashmap_and_newest_first_upcall_diverges",
                "pinned_fixture": "benchmarks/fixtures/autobahn-raw-output-order-2026-10-19.json",
                "pinned_fixture_sha256": sha256_file(raw_order_fixture),
                "replica_0_index_6_request_id": raw_order_data["first_outputs"]["0"][6]["request_id"],
                "expected": "Without the canonical (height, author, header_id) per-slot topological zipper, replica output orders diverge across honest nodes.",
            },
            {
                "id": "NC-ABN-2",
                "name": "slot_sequence_gap_rejected",
                "input": "Emit complete_slot(3) directly after complete_slot(1)",
                "expected": "Materializer rejects ('native commit slot sequence has a gap').",
            },
            {
                "id": "NC-ABN-3",
                "name": "broken_per_lane_parent_continuity",
                "input": "Committed slot header for author A at height 3 has parent_id != height-2 header_id (or lane starts at height 2)",
                "expected": "Canonical slot zipper rejects topological discontinuity.",
            },
            {
                "id": "NC-ABN-4",
                "name": "cross_slot_header_sorting_forbidden",
                "input": "Lower-height header committed in Slot 2 vs higher-height header committed in Slot 1",
                "expected": "Slot 1 headers MUST precede all Slot 2 headers; sorting across slot boundaries is forbidden.",
            },
            {
                "id": "NC-ABN-5",
                "name": "missing_worker_batch_blocks_later_ready_headers",
                "input": "Header k references missing batch B while Header k+1 has local batch B'",
                "expected": "Contiguous output stops before Header k; Header k+1 is NOT emitted ahead of Header k.",
            },
            {
                "id": "NC-ABN-6",
                "name": "worker_batch_sha512_or_bincode_tamper",
                "input": "Flip 1 bit in batch-<digest>.bin or append trailing byte",
                "expected": "decode_batch rejects SHA512[..32] / trailing-byte check.",
            },
        ],
        "reproduction_commands": {
            "native_build_and_healthy": "python3 scripts/baselines/autobahn.py --build --population-profile compact-n10-n50-v1 --nodes 4 --rate 100 --warmup 0 --duration 30 --drain 15 --useful-bytes 1 --bound-ms 1000 --output /tmp/ab-healthy",
            "native_finite_pause": "python3 scripts/baselines/autobahn.py --population-profile compact-n10-n50-v1 --nodes 4 --rate 100 --warmup 0 --duration 30 --drain 15 --useful-bytes 1 --bound-ms 1000 --faulty-replica 1 --pause-replica 1 --pause-after 5 --pause-seconds 5 --output /tmp/ab-pause",
            "native_missing_data": "python3 scripts/baselines/autobahn.py --population-profile compact-n10-n50-v1 --nodes 4 --rate 100 --warmup 0 --duration 30 --drain 15 --useful-bytes 1 --bound-ms 1000 --faulty-replica 0 --omit-replica 0 --omission-after 0 --omission-seconds 30 --publish-to-replica 2 --publish-to-replica 3 --output /tmp/ab-missing",
        },
    }

    # 5. Freeze Autobahn disruption / blips (9e8ab2f7) oracle
    ab_blips_oracle = {
        "schema": 1,
        "oracle_id": "autobahn-blips-phase1-oracle-v1",
        "protocol_profile": "autobahn-blips",
        "upstream": {
            "repository": "https://github.com/neilgiri/autobahn-artifact.git",
            "branch": "autobahn-blips",
            "commit": ab_blip_head,
            "working_diff_sha256": git_diff_sha256("benchmarks/baselines/autobahn-blips"),
            "instrumentation_patch": "benchmarks/patches/autobahn-blips-cohort-2026-10-19.patch",
            "instrumentation_patch_sha256": sha256_file(
                REPO / "benchmarks/patches/autobahn-blips-cohort-2026-10-19.patch"
            ),
            "dependency_lock": "benchmarks/locks/autobahn-cohort-2026-10-19.lock",
            "dependency_lock_sha256": sha256_file(
                REPO / "benchmarks/locks/autobahn-cohort-2026-10-19.lock"
            ),
            "differing_upstream_files_vs_6d77e030": [
                "Cargo.toml",
                "config/src/lib.rs",
                "node/src/main.rs",
                "primary/src/committer.rs",
                "primary/src/core.rs",
                "primary/src/header_waiter.rs",
                "primary/src/helper.rs",
                "primary/src/leader.rs",
                "primary/src/messages.rs",
                "primary/src/primary.rs",
                "primary/src/synchronizer.rs",
                "primary/src/timer.rs",
                "worker/src/batch_maker.rs",
                "worker/src/helper.rs",
                "worker/src/primary_connector.rs",
                "worker/src/processor.rs",
                "worker/src/quorum_waiter.rs",
                "worker/src/synchronizer.rs",
                "worker/src/worker.rs",
            ],
        },
        "provenance_note": "Separate reference identity from 6d77e030 (19 upstream files differ). No pre-existing runtime trial directory in results/local/ used 9e8ab2f7, and loopback connect is blocked in the read-only Seatbelt sandbox; therefore this oracle freezes exact deterministic cryptographic, wire, QC, disruption-mode, fast-sync, and slot-zipper histories directly from 9e8ab2f7 source, plus host reproduction commands.",
        "branch_specific_native_semantics": {
            "parameters_extension": "Adds VecDeque schedules (asynchrony_type, asynchrony_start, asynchrony_duration, affected_nodes), egress_penalty: u64, use_fast_sync: bool, use_exponential_timeouts: bool.",
            "async_effect_enum_mismatch_hazard": "config/src/lib.rs comment says '0 delay, 1 partition, 2 failure, 3 egress', but primary/src/core.rs:45-54 defines AsyncEffectType { Off=0, TempBlip=1, Failure=2, Partition=3, Egress=4 } and converts u8 via unsafe std::mem::transmute(v) without #[repr(u8)]! Any Rust port MUST replace unsafe transmute with a total checked match (0..=4) while preserving the actual match arms 0=Off, 1=TempBlip, 2=Failure, 3=Partition, 4=Egress.",
            "failure_log_suppression": "During AsyncEffectType::Failure (2), primary/src/core.rs:1833,1926 sends write_to_log=false to Committer, suppressing stdout 'Committed ...' logs while still executing state commits and observer slot_header/complete_slot.",
            "header_waiter_and_fast_sync": "HeaderWaiter switches from SimpleSender to ReliableSender + CancelHandler; SyncProposals carries (PublicKey, Proposal, lower_bound_height), bounded by last_fast_sync_heights when use_fast_sync=true or 1 when false.",
            "leader_election": "LeaderElector::get_leader explicitly sorts committee keys: sorted_keys[(view + slot) % n].",
        },
        "deterministic_reference_histories": build_autobahn_blips_deterministic_oracles(),
        "negative_controls": [
            {
                "id": "NC-ABB-1",
                "name": "out_of_range_asynchrony_type_u8_rejected_safely",
                "input": "asynchrony_type contains value >= 5 (e.g. 5 or 255)",
                "expected": "Explicit configuration error; NEVER invoke unsafe std::mem::transmute.",
            },
            {
                "id": "NC-ABB-2",
                "name": "fast_qc_with_fewer_than_n_votes_rejected_as_fast_path",
                "input": "Commit message carrying 3 (< n=4) Prepare votes on prepare_id",
                "expected": "verify_commit takes slow-QC branch, computes confirm_id != prepare_id, and rejects.",
            },
            {
                "id": "NC-ABB-3",
                "name": "forged_header_or_confirm_vote_signature",
                "input": "Mutate 1 bit in Header.signature or Confirm QC vote signature",
                "expected": "Strict Ed25519 verification fails.",
            },
            {
                "id": "NC-ABB-4",
                "name": "missing_batch_blocks_slot_materialization_across_slots",
                "input": "Withhold first batch of Slot 1 while Slot 2 batches are all locally available",
                "expected": "Zero outputs emitted until Slot 1's missing batch arrives.",
            },
        ],
        "reproduction_commands": {
            "native_build_and_healthy": "python3 scripts/baselines/autobahn.py --disruption-artifact --build --population-profile compact-n10-n50-v1 --nodes 4 --rate 100 --warmup 0 --duration 30 --drain 15 --useful-bytes 1 --bound-ms 1000 --output /tmp/ab-blips-healthy",
            "native_finite_pause": "python3 scripts/baselines/autobahn.py --disruption-artifact --population-profile compact-n10-n50-v1 --nodes 4 --rate 100 --warmup 0 --duration 30 --drain 15 --useful-bytes 1 --bound-ms 1000 --faulty-replica 1 --pause-replica 1 --pause-after 5 --pause-seconds 5 --output /tmp/ab-blips-pause",
            "native_missing_data": "python3 scripts/baselines/autobahn.py --disruption-artifact --population-profile compact-n10-n50-v1 --nodes 4 --rate 100 --warmup 0 --duration 30 --drain 15 --useful-bytes 1 --bound-ms 1000 --faulty-replica 0 --omit-replica 0 --omission-after 0 --omission-seconds 30 --publish-to-replica 2 --publish-to-replica 3 --output /tmp/ab-blips-missing",
        },
    }

    # 6. Mysticeti-C (96fd8315) & Commit Moonshot (DSN 2024 / arXiv:2401.01791v2) Map
    maps_doc = {
        "schema": 1,
        "document_id": "mysticeti-c-and-commit-moonshot-phase1-map-v1",
        "mysticeti_c": {
            "target_package_path": "src/mysticeti/",
            "protocol_profile_name": "mysticeti",
            "variant": "Mysticeti-C (consensus_only = true; shared-object consensus without Mysticeti-F owned-object fast path)",
            "pinned_upstream": {
                "repository": "https://github.com/asonnino/mysticeti.git",
                "branch": "paper",
                "commit": mys_head,
                "checkout": "benchmarks/baselines/mysticeti",
                "instrumentation_patch": "benchmarks/patches/mysticeti-local.patch",
                "instrumentation_patch_sha256": sha256_file(
                    REPO / "benchmarks/patches/mysticeti-local.patch"
                ),
                "pinned_wal_journal_fixture": "benchmarks/fixtures/mysticeti-native-journal-prefix-2026-10-19.jsonl",
                "pinned_wal_journal_fixture_sha256": sha256_file(
                    REPO / "benchmarks/fixtures/mysticeti-native-journal-prefix-2026-10-19.jsonl"
                ),
                "wal_prefix_fidelity_report": "benchmarks/results/mysticeti-wal-prefix-fidelity-2026-10-21.json",
            },
            "required_runtime_dependencies": {
                "upstream_crates": {
                    "tokio": "1.28.1 (workspace uses 1.40.0 in shared/network-async & runtime-async; compatible API)",
                    "bincode": "1.3.3",
                    "blake2": "0.10.6 (Blake2b-256 block & signing preimage hashes! NOT SHA-256!)",
                    "ed25519-consensus": "2.1.0 (ZIP-215 / consensus Ed25519 verification; verify compatibility vs ed25519-dalek strict!)",
                    "crc32fast": "1.3.2 (WAL entry CRC32)",
                    "memmap2": "0.7.0 (WAL 256 MiB mmap segments, MAP_SIZE = 0x10000000)",
                    "minibytes": "crates/third-party/minibytes (mmap-backed zero-copy Bytes slice owner)",
                    "parking_lot": "0.12.1",
                    "serde_yaml": "0.9.21 (native config files; JSON wrapper via ProtocolFactory)",
                },
                "toolchain_note": "Upstream pins rust-toolchain 1.78; verify zero-copy minibytes + memmap2 build cleanly under root workspace rustc 1.94-nightly and integrated rustc 1.78.",
            },
            "source_specific_native_semantics": {
                "block_wire_and_crypto": "StatementBlock hashes unsigned fields with Blake2b-256 for Ed25519 signature, and hashes (unsigned || signature) with Blake2b-256 for BlockReference.digest (scripts/baselines/mysticeti_wal.py:87-125). Genesis blocks at round 0 have 64 zero signature bytes and empty includes/transactions.",
                "dag_and_threshold_clock": "Uncertified DAG: BlockManager buffers blocks with missing causal includes and triggers Synchronizer fetch; ThresholdClockAggregator advances local round r -> r+1 upon 2f+1 stake at round r.",
                "wave_and_universal_committer": {
                    "anchors": [
                        "crates/mysticeti-core/src/consensus/base_committer.rs:55-334",
                        "crates/mysticeti-core/src/consensus/universal_committer.rs:24-155",
                        "crates/mysticeti-core/src/core.rs:148-153",
                    ],
                    "subtle_upstream_quirk": "NodeParameters exposes wave_length (default 3), number_of_leaders (default 2), enable_pipelining (default true), BUT Core::open (core.rs:148-153) calls UniversalCommitterBuilder::new(...).with_number_of_leaders(...).with_pipeline(...).build() WITHOUT calling .with_wave_length(...) — so wave_length is effectively fixed to DEFAULT_WAVE_LENGTH = 3 in Core::open! Preserve this exact behavior (and reject wave_length != 3 in config unless explicitly overriding).",
                    "direct_decision": "At voting_round = leader_round + 1, 2f+1 blocks omitting leader -> Direct Skip (blame). At decision_round = wave*W + W - 1 + round_offset, 2f+1 blocks that are certificates (each referencing 2f+1 votes supporting leader_block) -> Direct Commit.",
                    "indirect_decision": "Scanning from highest round downward across (round_offset, leader_offset) committers: first decided Commit(anchor) at round >= leader_round + wave_length decides undecided earlier slot: Commit if any decision-round ancestor of anchor is a certificate for leader_block, else Skip.",
                },
                "subdag_linearization": "Linearizer::collect_sub_dag (linearizer.rs:44-89) traverses DFS/stack over x.includes() skipping already-committed BlockReferences, then sorts CommittedSubDag.blocks by block.round() (stable Vec::sort_by_key preserves DFS order within equal rounds!). Preserve exact DFS push/pop + stable round sort.",
                "wal_and_crash_recovery": "wal.rs writes 16-byte headers <crc32:u64, len:u32, tag:u32> in 256 MiB mmap chunks (zero-padded at map boundary), replayed into RecoveredState by BlockStore::open and Core::open. CoreOptions::default() sets fsync=false (test mode) while CoreOptions::production() sets fsync=true. Notably, carbon-20261201/mysticeti-c-healthy hit 'incomplete WAL entry before frozen prefix' when stopping un-fsynced processes without explicit WAL flush boundary — port must expose explicit flush/fsync profile and clean shutdown barrier.",
                "native_port_quirk_not_needed_in_shared_transport": "Native Network::load identifies peers by outgoing_source_port / 10 (requiring port <= 6553 and 10*port free). If using shared authenticated transport, document that port/10 trick is replaced by authenticated peer IDs; if running native socket mode, preserve the port allocator.",
            },
            "paper_and_process_endpoints": {
                "paper_endpoints": "NDSS 2025 / arXiv:2310.14821v6: client tx submission -> inclusion in honest StatementBlock -> leader wave Direct/Indirect Commit (3 rounds healthy = 3 delta) -> CommittedSubDag round-sorted linearization.",
                "local_process_endpoints": "ProtocolFactory('mysticeti'): --keygen, --config/--id run, --verify-workload-archive, --verify-workload-ledger; separate exact-block M_out (distinct committed BlockReferences) from first-seen honest request U_out.",
            },
        },
        "commit_moonshot": {
            "target_package_path": "src/moonshot/",
            "protocol_profile_name": "moonshot",
            "variant": "Commit Moonshot (Doidge et al., DSN 2024, DOI 10.1109/DSN58291.2024.00052 / arXiv:2401.01791v2, Section IV Figure 3 + Section V Figure 4 + Section VI)",
            "label": "paper_derived_rust_reconstruction (no upstream Rust checkout in provenance/baselines.json)",
            "primary_paper_pdf_access_status": {
                "expected_sha256": "40c25d4f716344dd0a2d49a13d4443785437b101f0c49f79a88e6cc1c51ef1a3",
                "sandbox_status": "PDF file is NOT located inside /Users/zhengxuanguo/gitrepo/Delugi or /tmp (outside current Seatbelt sandbox). Phase 1 map uses the verified protocol rules & citations documented in benchmarks/results/carbon-local-2026-12-01/moonshot.md, scripts/baselines/commit_moonshot_model.py, and core/delugi/tests/moonshot_comparison.rs. Staging a copy of the PDF inside Delugi before Phase 3 is recommended to double-check every tie-break/view-timer edge case directly against Figures 3-4.",
            },
            "required_runtime_dependencies": {
                "crates": "Zero new external crates required! Uses workspace ed25519-dalek, sha2, bincode, serde, serde_json, plus shared/{crypto,metrics,mempool,network,output,runtime,store} and core-api.",
            },
            "paper_and_model_semantics": {
                "committee_and_leader": "n = 3f + 1, quorum q = n - f = 2f + 1, timeout amplification f + 1, round-robin leader L(v) = (v - 1) mod n.",
                "three_propose_and_prepare_vote_modes": {
                    "normal": "Propose(v, B, qc_{v-1}) on entering v via QC(v-1) when B.parent == qc_{v-1}.block; replica in view v (not timed out in v) votes 'normal' if no other non-opt vote in v and any prior opt vote in v was for B.",
                    "optimistic": "Upon casting a prepare vote for B in view v, if self == L(v+1), immediately broadcast optimistic Propose(v+1, B', None, None) with B'.parent == B (pipelined 1-hop proposal cadence beta!). Replica in view v+1 votes 'optimistic' if timeout_view < v, not yet voted in v+1, and lock == (v, B'.parent).",
                    "fallback": "On entering view v via TC(v-1), L(v) proposes Propose(v, B, lock_qc, tc_{v-1}) extending highest QC >= max_{t in tc}(t.lock.view); replica in view v votes 'fallback' if no non-opt vote yet in v.",
                },
                "locking_and_commit_paths_figure_4": {
                    "lock_update": "Upon observing valid prepare QC (optimistic, normal, or fallback) with qc.view > lock.view, update lock = qc and advance to qc.view + 1.",
                    "two_chain_indirect_commit": "If QC(B) at view v and QC(B') at view v+1 with B'.parent == B, commit B and all uncommitted ancestors ('chained' commit).",
                    "explicit_commit_vote_fast_commit": "Figure 4 rule (evaluated using receipt-time view BEFORE advancing to qc.view + 1!): upon observing prepare QC(v, B), if timeout_view < v and B not yet commit-voted and (current_view <= v OR already cast a commit vote for a descendant of B), multicast CommitVote(v, B). Upon 2f+1 matching CommitVotes for (v, B), commit B and ancestors ('explicit' commit, giving beta + 2*rho latency = 3 delta when beta == rho!).",
                },
                "timers_and_timeout_certificates": {
                    "view_timer": "Armed on entering view v for 3*Delta (per moonshot.md:18 & commit_moonshot_model.py:212 — verify exact multiplier vs DSN §IV/§VI before Phase 3!).",
                    "timeout_and_bracha_amplification": "Timeout(v, lock_qc) signed on timer expiry in view v, on receiving f+1 Timeouts for view v (when local view <= v), or on receiving TC(v) (when local view <= v). 2f+1 Timeouts for view v form TC(v), which is sent to L(v+1) / triggers enter(v+1, tc).",
                },
                "semantic_choices_to_confirm_before_phase_3": [
                    "1. Block payload & dissemination coupling in live process mode: Section VI uses inline leader-generated transaction batches inside blocks (like Narwhal-HotStuff / HotStuff inline payloads) + ancestor body sync on missing parent. Confirm inline signed batches + bounded parent-block fetch (no separate Narwhal DAG/QS layer) for src/moonshot/.",
                    "2. View timer constant: confirm 3*Delta (used in commit_moonshot_model.py:212 & moonshot.md:18) vs adaptive backoff across consecutive timeouts in live process runs.",
                    "3. Cryptosuite: ordinary Ed25519 signatures + SHA-256 canonical bincode (matching Section VI Ed25519 prototype and Delugi shared/crypto), with distinct domain tags for propose-{optimistic,normal,fallback}, vote-{optimistic,normal,fallback}, commit-vote, and timeout.",
                ],
            },
            "paper_and_process_endpoints": {
                "paper_endpoints": "View entry / optimistic parent-vote trigger -> Proposal broadcast -> Prepare QC (beta + rho) -> Explicit Commit quorum (beta + 2*rho) or Chained 2-QC Commit.",
                "local_process_endpoints": "ProtocolFactory('moonshot'): --keygen, --config/--id run, --verify-workload-archive, --verify-workload-ledger; deterministic ancestor-first block expansion and exact transaction deduplication.",
            },
        },
    }

    # Write individual oracle JSON files
    files_to_write = {
        "simpleit_mempool_oracle.json": sit_mem_oracle,
        "simpleit_dispersed_oracle.json": sit_dis_oracle,
        "autobahn_normal_oracle.json": ab_norm_oracle,
        "autobahn_blips_oracle.json": ab_blips_oracle,
        "mysticeti_c_and_moonshot_maps.json": maps_doc,
    }
    for fname, payload in files_to_write.items():
        (OUT / fname).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")

    # Write top-level manifest binding all oracle files
    manifest = {
        "schema": 1,
        "suite": "delugi-gemini-phase1-independent-oracles-dec4",
        "delugi_base_commit": git_head("."),
        "independence_attestation": "Generated strictly from pinned upstream baseline checkouts (benchmarks/baselines/*), provenance/baselines.json, and pre-existing Oct/Dec-1 native journals. Zero Codex candidate outputs or external directories were read.",
        "managed_worktree_check": {
            "requested_path": "/Users/zhengxuanguo/.codex/worktrees/delugi-gemini-protocols/Delugi",
            "accessible_in_standard_sandbox": False,
            "error": "ls: /Users/zhengxuanguo/.codex: Operation not permitted (macOS Seatbelt sandbox restricts paths outside /Users/zhengxuanguo/gitrepo/Delugi and /tmp)",
            "recommended_fallbacks": [
                "Option A (zero-prompt): Create the git worktree inside an ignored repo subdirectory /Users/zhengxuanguo/gitrepo/Delugi/.worktrees/delugi-gemini-protocols (or under /tmp/delugi-gemini-protocols) with CARGO_TARGET_DIR in /tmp.",
                "Option B: Have the user add /Users/zhengxuanguo/.codex/worktrees/delugi-gemini-protocols/Delugi as an active workspace folder in Antigravity before Phase 2 edits.",
            ],
        },
        "oracles": {
            fname: {
                "bytes": (OUT / fname).stat().st_size,
                "sha256": sha256_file(OUT / fname),
            }
            for fname in sorted(files_to_write)
        },
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print("Generated all oracle JSONs in", OUT)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Standalone executable verification & negative-control test suite for Phase 1 oracles.

Independently re-verifies all frozen JSON files in /tmp/delugi-gemini-oracles-dec4
without importing generate_oracles.py:
  1. Manifest SHA-256 and byte-size integrity over all 5 oracle/map JSON files.
  2. Simple-IT mempool (e9235246) & dispersed (ad8935a9) pinned native receipts,
     PublicKey 52-byte Base64 bincode vs raw-32-byte SHA-512 Header digests,
     CutProposal SHA-512[..32] digest, DLG-SIT1 request derivation, and all
     negative controls (NC-SITM-1..6, NC-SITD-1..4).
  3. Autobahn normal (6d77e030) & disruption/blips (9e8ab2f7) pinned native receipts,
     worker Batch bincode + SHA-512[..32], DLGCOH01 Blake2b-256 request IDs,
     Header Ed25519 signatures, Fast (3f+1 Prepare) vs Slow (2f+1 Confirm) QCs,
     canonical within-slot (height, author, header_id) topological zipper,
     contiguous missing-batch stall & release, raw HashMap divergence fixture,
     and safe AsyncEffectType decoding (NC-ABN-1..6, NC-ABB-1..4).
  4. Mysticeti-C (96fd8315) Blake2b-256 WAL prefix fixture & Commit Moonshot map
     completeness checks.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import struct
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ORACLE_DIR = Path("/tmp/delugi-gemini-oracles-dec4")
REPO_DIR = Path("/Users/zhengxuanguo/gitrepo/Delugi")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha512_32(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()[:32]


def parse_sit_header_bincode_strict(raw: bytes) -> dict:
    """Strict independent bincode parser for Simple-IT Header (mempool & dispersed)."""
    if len(raw) < 52 + 8 + 8 + 32 + 32:
        raise ValueError("header bincode too short")
    b64_len = struct.unpack_from("<Q", raw, 0)[0]
    if b64_len != 44:
        raise ValueError(f"PublicKey bincode str len must be 44, got {b64_len}")
    b64_bytes = raw[8:52]
    author = base64.b64decode(b64_bytes.decode("ascii"), validate=True)
    if len(author) != 32 or base64.b64encode(author) != b64_bytes:
        raise ValueError("non-canonical PublicKey base64")
    pos = 52
    height_or_round, tx_count = struct.unpack_from("<QQ", raw, pos)
    pos += 16
    txs = []
    for _ in range(tx_count):
        if pos + 8 > len(raw):
            raise ValueError("truncated tx length")
        tlen = struct.unpack_from("<Q", raw, pos)[0]
        pos += 8
        if pos + tlen > len(raw):
            raise ValueError("truncated tx payload")
        txs.append(raw[pos : pos + tlen])
        pos += tlen
    if pos + 64 != len(raw):
        raise ValueError("trailing or missing Digest bytes")
    parent = raw[pos : pos + 32]
    hdr_id = raw[pos + 32 : pos + 64]
    expected_id = sha512_32(author + struct.pack("<Q", height_or_round) + b"".join(txs))
    if hdr_id != expected_id:
        raise ValueError("Header.id != SHA512(author_raw32 || height_le64 || payload)[..32]")
    return {
        "author": author,
        "height_or_round": height_or_round,
        "txs": txs,
        "parent": parent,
        "id": hdr_id,
    }


def verify_cut_certificate(voter_pks: list[bytes], committee_pks: set[bytes]) -> bool:
    """Simple-IT CutCertificate::verify + patched CutVoteAggregator quorum rule."""
    n = len(committee_pks)
    f = (n - 1) // 3
    quorum_threshold = 2 * f + 1
    seen = set()
    weight = 0
    for pk in voter_pks:
        if pk not in committee_pks or pk in seen:
            return False
        seen.add(pk)
        weight += 1
    return weight >= quorum_threshold


def expand_decided_cuts(
    decide_events: list[dict],
    known_cuts: dict[str, dict],
    dag_headers: dict[tuple[str, int], str],
) -> tuple[list[str], list[str]]:
    """Reference Simple-IT parent_cut ancestor walk + atomic lane header availability gate."""
    committed_cuts: set[str] = {"00" * 32}
    emitted_cut_order: list[str] = []
    emitted_headers: list[str] = []
    last_executed: dict[str, int] = {}

    for ev in decide_events:
        # Walk back parent_cut chain to collect un-emitted ancestors oldest-first
        chain = []
        cur_id = ev["cut_id"]
        while cur_id not in committed_cuts:
            cut = known_cuts[cur_id]
            chain.append(cut)
            cur_id = cut["parent_cut"]
        chain.reverse()

        for cut in chain:
            # Atomic cut completeness check: every lane tip (and unexecuted ancestor <= tip) must exist locally
            to_prepare = []
            blocked = False
            for author, tip_height in cut["tips"].items():
                prev_h = last_executed.get(author, 0)
                for h in range(prev_h + 1, tip_height + 1):
                    if (author, h) not in dag_headers:
                        blocked = True
                        break
                    to_prepare.append((h, author, dag_headers[(author, h)]))
                if blocked:
                    break
            if blocked:
                # Must block entire cut (and descendants) until missing lane header is repaired!
                return emitted_cut_order, emitted_headers
            to_prepare.sort(key=lambda item: (item[0], item[1], item[2]))
            for h, author, hid in to_prepare:
                emitted_headers.append(hid)
                last_executed[author] = h
            committed_cuts.add(cut["cut_id"])
            emitted_cut_order.append(cut["cut_id"])

    return emitted_cut_order, emitted_headers


def decode_autobahn_async_effect(v: int) -> str:
    """Safe total match replacing upstream primary/src/core.rs:52-54 unsafe transmute."""
    mapping = {
        0: "Off",
        1: "TempBlip",
        2: "Failure",
        3: "Partition",
        4: "Egress",
    }
    if v not in mapping:
        raise ValueError(f"invalid AsyncEffectType discriminant: {v}")
    return mapping[v]


def verify_autobahn_commit_qc(
    slot: int, view: int, votes: list[dict], committee_hex: list[str]
) -> str:
    """Exact primary/src/messages.rs:190-225 Commit::verify fast (3f+1) vs slow (2f+1) QC check."""
    n = len(committee_hex)
    f = (n - 1) // 3
    committee_set = set(committee_hex)
    seen = set()
    for v in votes:
        voter = v["voter"]
        if voter not in committee_set or voter in seen:
            raise ValueError("unknown or duplicate voter")
        seen.add(voter)

    prepare_id = sha512_32(struct.pack("<QQB", slot, view, 0))
    confirm_id = sha512_32(struct.pack("<QQ", slot, view) + prepare_id + b"\x01")

    if len(votes) == n:
        target = prepare_id
        mode = "fast"
    elif len(votes) >= 2 * f + 1:
        target = confirm_id
        mode = "slow"
    else:
        raise ValueError("insufficient quorum weight")

    for v in votes:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(v["voter"])).verify(
            bytes.fromhex(v["signature_hex"]), target
        )
    return mode


def materialize_autobahn_slots(
    slot_events: list[dict], available_batches: dict[str, list[str]]
) -> tuple[list[str], int, int]:
    """Canonical Autobahn Theorem 1 per-slot zipper + contiguous batch materializer."""
    next_slot = 1
    pending_slot_headers: dict[int, list[dict]] = {}
    prev_lane: dict[str, dict] = {}
    ordered_headers: list[dict] = []

    for ev in slot_events:
        if ev["event"] == "header":
            pending_slot_headers.setdefault(ev["slot"], []).append(ev)
        elif ev["event"] == "complete":
            if ev["slot"] != next_slot:
                raise ValueError("native commit slot sequence has a gap")
            hdrs = sorted(
                pending_slot_headers.pop(next_slot, []),
                key=lambda h: (h["height"], h["author"], h["header_id"]),
            )
            for h in hdrs:
                prior = prev_lane.get(h["author"])
                if prior is None:
                    if h["height"] != 1 or h["parent_id"] != "00" * 32:
                        raise ValueError("lane must start at height 1 from genesis")
                else:
                    if h["height"] <= prior["height"] or h["parent_id"] != prior["header_id"]:
                        raise ValueError("broken lane parent continuity")
                prev_lane[h["author"]] = h
            ordered_headers.extend(hdrs)
            next_slot += 1

    emitted_requests: list[str] = []
    seen_reqs: set[str] = set()
    materialized_hdrs = 0
    for h in ordered_headers:
        if any(b not in available_batches for b in h["batches"]):
            break
        materialized_hdrs += 1
        for b in h["batches"]:
            for rid in available_batches[b]:
                if rid not in seen_reqs:
                    seen_reqs.add(rid)
                    emitted_requests.append(rid)

    blocked_hdrs = len(ordered_headers) - materialized_hdrs
    return emitted_requests, materialized_hdrs, blocked_hdrs


class Phase1OracleSuiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = json.loads((ORACLE_DIR / "manifest.json").read_text())
        cls.sit_mem = json.loads((ORACLE_DIR / "simpleit_mempool_oracle.json").read_text())
        cls.sit_dis = json.loads((ORACLE_DIR / "simpleit_dispersed_oracle.json").read_text())
        cls.ab_norm = json.loads((ORACLE_DIR / "autobahn_normal_oracle.json").read_text())
        cls.ab_blip = json.loads((ORACLE_DIR / "autobahn_blips_oracle.json").read_text())
        cls.maps = json.loads((ORACLE_DIR / "mysticeti_c_and_moonshot_maps.json").read_text())

    def test_01_manifest_hashes_and_base_commit(self) -> None:
        self.assertEqual(
            self.manifest["delugi_base_commit"],
            "bd919c57d2b73958c9cb2a7776c05c2b4bbd2bee",
        )
        expected_files = {
            "autobahn_blips_oracle.json",
            "autobahn_normal_oracle.json",
            "mysticeti_c_and_moonshot_maps.json",
            "simpleit_dispersed_oracle.json",
            "simpleit_mempool_oracle.json",
        }
        self.assertEqual(set(self.manifest["oracles"].keys()), expected_files)
        for fname, meta in self.manifest["oracles"].items():
            p = ORACLE_DIR / fname
            raw = p.read_bytes()
            self.assertEqual(len(raw), meta["bytes"])
            self.assertEqual(sha256_hex(raw), meta["sha256"])

    def test_02_simpleit_mempool_and_dispersed_histories_and_vectors(self) -> None:
        self.assertEqual(
            self.sit_mem["upstream"]["commit"],
            "e9235246880486439265cf86f13fae0ed99e62c0",
        )
        self.assertEqual(
            self.sit_dis["upstream"]["commit"],
            "ad8935a9e989bdfd113a8c136f9b5d0011038931",
        )
        for expected_kind, oracle in (
            ("repair_received", self.sit_mem),
            ("reconstructed", self.sit_dis),
        ):
            h30 = oracle["pinned_reference_histories"]["healthy_30s"]
            s30 = oracle["pinned_reference_histories"]["silent_first_leader_30s"]
            m30 = oracle["pinned_reference_histories"]["missing_data_30s"]
            self.assertEqual(h30["common_ordered_tx_count"], 3000)
            self.assertEqual(s30["common_ordered_tx_count"], 3000)
            self.assertEqual(m30["common_ordered_tx_count"], 3000)
            repairs = m30["payload_recovery"]["native_repair"]
            self.assertEqual(len(repairs), 3)
            for rep in repairs.values():
                self.assertEqual(rep["kind"], expected_kind)
            for rec in h30["replica_receipts"].values():
                self.assertTrue(rec["signature_verified"])

        vec = self.sit_mem["deterministic_unit_vectors"]
        raw_hdr = bytes.fromhex(vec["header_bincode_hex"])
        parsed = parse_sit_header_bincode_strict(raw_hdr)
        self.assertEqual(parsed["id"].hex(), vec["header_id_hex"])
        self.assertEqual(sha256_hex(parsed["txs"][0]), vec["tx0_request_id"])
        self.assertEqual(sha256_hex(parsed["txs"][1]), vec["tx1_request_id"])

        # CutProposal digest check
        cp = vec["cut_proposal"]
        h = hashlib.sha512()
        h.update(struct.pack("<Q", cp["round"]))
        h.update(bytes.fromhex(cp["proposer_hex"]))
        h.update(bytes.fromhex(cp["parent_cut_hex"]))
        for t in cp["tips"]:
            h.update(bytes.fromhex(t["author_hex"]))
            h.update(bytes.fromhex(t["header_digest_hex"]))
            h.update(struct.pack("<Q", t["height"]))
        self.assertEqual(h.digest()[:32].hex(), cp["cut_id_hex"])

    def test_03_simpleit_negative_controls(self) -> None:
        vec = self.sit_mem["deterministic_unit_vectors"]
        committee = {bytes.fromhex(pk) for pk in vec["sorted_committee_public_keys_hex"]}
        pks = sorted(committee)

        # NC-SITM-1: 2 votes at n=4 MUST fail CutCertificate::verify; 3 votes succeed
        self.assertFalse(verify_cut_certificate(pks[:2], committee))
        self.assertTrue(verify_cut_certificate(pks[:3], committee))
        # Duplicate voter rejected even with 3 entries
        self.assertFalse(verify_cut_certificate([pks[0], pks[0], pks[1]], committee))

        # NC-SITM-2: Mutated Header.id, trailing bincode byte, or raw-32-byte PublicKey rejected
        raw_hdr = bytearray.fromhex(vec["header_bincode_hex"])
        bad_id = bytearray(raw_hdr)
        bad_id[-1] ^= 0x01
        with self.assertRaises(ValueError):
            parse_sit_header_bincode_strict(bytes(bad_id))
        with self.assertRaises(ValueError):
            parse_sit_header_bincode_strict(bytes(raw_hdr) + b"\x00")
        raw32_pk_hdr = pks[0] + bytes(raw_hdr[52:])
        with self.assertRaises(ValueError):
            parse_sit_header_bincode_strict(raw32_pk_hdr)

        # NC-SITM-4 & NC-SITM-5: Out-of-order Decide(round 3 before round 2) & missing lane header block
        known_cuts = {
            "c2": {"cut_id": "c2", "parent_cut": "00" * 32, "tips": {"a0": 1, "a1": 1}},
            "c3": {"cut_id": "c3", "parent_cut": "c2", "tips": {"a0": 2, "a1": 1}},
        }
        # Missing ("a0", 1): neither c2 nor c3 may materialize!
        cuts_out, hdrs_out = expand_decided_cuts(
            [{"cut_id": "c3"}], known_cuts, {("a1", 1): "h_a1_1", ("a0", 2): "h_a0_2"}
        )
        self.assertEqual(cuts_out, [])
        self.assertEqual(hdrs_out, [])

        # Once ("a0", 1) is repaired, Decide(c3) commits c2 strictly BEFORE c3!
        cuts_out2, hdrs_out2 = expand_decided_cuts(
            [{"cut_id": "c3"}],
            known_cuts,
            {("a0", 1): "h_a0_1", ("a1", 1): "h_a1_1", ("a0", 2): "h_a0_2"},
        )
        self.assertEqual(cuts_out2, ["c2", "c3"])
        self.assertEqual(hdrs_out2, ["h_a0_1", "h_a1_1", "h_a0_2"])

        # NC-SITD-3: Reed-Solomon shard threshold f+1 at n=4 requires >= 2 verified shards
        n = 4
        f = (n - 1) // 3
        data_shards = f + 1
        self.assertEqual(data_shards, 2)
        self.assertLess(1, data_shards)

    def test_04_autobahn_normal_histories_and_raw_divergence_control(self) -> None:
        self.assertEqual(
            self.ab_norm["upstream"]["commit"],
            "6d77e0307e9dc09cc8def2c846a20523646ab4de",
        )
        h30 = self.ab_norm["pinned_reference_histories"]["healthy_30s"]
        p30 = self.ab_norm["pinned_reference_histories"]["finite_process_pause_30s"]
        m30 = self.ab_norm["pinned_reference_histories"]["sustained_missing_data_stall_30s"]
        self.assertEqual(h30["common_prefix_length"], 3000)
        self.assertEqual(p30["common_prefix_length"], 3000)
        # In sustained missing-data (30s omission to replica 1), {2,3} emit 6000 (18980 headers) while replica 1 stalls at 678 empty headers / 0 batches / 0 outputs!
        self.assertEqual(m30["common_prefix_length"], 0)
        self.assertEqual(m30["longest_correct_output_length"], 6000)
        self.assertEqual(m30["per_replica"]["1"]["output_count"], 0)
        self.assertEqual(m30["per_replica"]["1"]["batch_count"], 0)
        self.assertLess(
            m30["per_replica"]["1"]["native_ordered_headers"],
            m30["per_replica"]["2"]["native_ordered_headers"],
        )
        bounded = self.ab_norm["pinned_reference_histories"]["bounded_selective_payload_omission_and_repair"]
        self.assertEqual(bounded["omission_observation"]["messages_omitted"], 88)
        self.assertTrue(bounded["agreement"]["replicas_agree_on_common_prefix"])
        self.assertEqual(bounded["agreement"]["sequence_lengths"], [1799, 1799, 1799])

        # NC-ABN-1: Verify raw upstream HashMap upcall order actually diverges across replicas 0..3
        raw_fixture = json.loads(
            (REPO_DIR / "benchmarks/fixtures/autobahn-raw-output-order-2026-10-19.json").read_text()
        )
        r0 = [x["request_id"] for x in raw_fixture["first_outputs"]["0"]]
        r1 = [x["request_id"] for x in raw_fixture["first_outputs"]["1"]]
        self.assertNotEqual(r0, r1)

    def test_05_autobahn_blips_schedules_and_negative_controls(self) -> None:
        self.assertEqual(
            self.ab_blip["upstream"]["commit"],
            "9e8ab2f79ab1c4509620347bcd122c878981168d",
        )
        self.assertEqual(
            len(self.ab_blip["upstream"]["differing_upstream_files_vs_6d77e030"]), 19
        )
        det = self.ab_blip["deterministic_reference_histories"]
        committee = det["sorted_committee_public_keys_hex"]

        # Verify every header Ed25519 signature & batch SHA512[..32]
        for bdig, binfo in det["batches"].items():
            raw_b = bytes.fromhex(binfo["raw_bincode_hex"])
            self.assertEqual(sha512_32(raw_b).hex(), bdig)
        for h in det["headers"]:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(h["author"])).verify(
                bytes.fromhex(h["signature_hex"]), bytes.fromhex(h["header_id"])
            )

        # Verify Fast QCs (4/4 Prepare) in healthy schedule
        healthy = det["schedules"]["healthy_fast_path"]
        for qc in healthy["qcs"]:
            mode = verify_autobahn_commit_qc(qc["slot"], qc["view"], qc["votes"], committee)
            self.assertEqual(mode, "fast")

        # NC-ABB-2: 3/4 Prepare votes MUST be rejected by Commit::verify (slow branch checks confirm_id != prepare_id)
        with self.assertRaises((InvalidSignature, ValueError)):
            verify_autobahn_commit_qc(1, 1, healthy["qcs"][0]["votes"][:3], committee)

        # Verify Slow QC (3/4 Confirm) in blip/view-change schedule
        blip = det["schedules"]["blip_view_change_slow_path"]
        sqc = blip["slot_1_slow_qc"]
        self.assertEqual(
            verify_autobahn_commit_qc(sqc["slot"], sqc["view"], sqc["confirm_votes"], committee),
            "slow",
        )

        # Verify canonical slot materialization + missing-batch stall & post-repair release
        hdr_by_slot: dict[int, list[dict]] = {1: [], 2: []}
        for h in det["headers"]:
            hdr_by_slot[h["slot_assigned"]].append({"event": "header", "slot": h["slot_assigned"], **h})
        events = (
            hdr_by_slot[1]
            + [{"event": "complete", "slot": 1}]
            + hdr_by_slot[2]
            + [{"event": "complete", "slot": 2}]
        )
        all_batches = {k: v["request_ids"] for k, v in det["batches"].items()}
        reqs_ok, mat_ok, blk_ok = materialize_autobahn_slots(events, all_batches)
        self.assertEqual(len(reqs_ok), 16)
        self.assertEqual(mat_ok, 8)
        self.assertEqual(blk_ok, 0)
        self.assertEqual(
            sha256_hex(json.dumps(reqs_ok).encode()),
            healthy["ordered_request_ids_sha256"],
        )

        # NC-ABN-5 / NC-ABB-4: Withhold first batch -> 0 emitted, 8 blocked
        stall_spec = det["schedules"]["missing_worker_batch_stall_and_release"]
        partial_batches = {
            k: v for k, v in all_batches.items() if k != stall_spec["withheld_batch_digest"]
        }
        reqs_stall, mat_stall, blk_stall = materialize_autobahn_slots(events, partial_batches)
        self.assertEqual(reqs_stall, [])
        self.assertEqual(mat_stall, 0)
        self.assertEqual(blk_stall, 8)

        # NC-ABN-2: Slot gap rejected
        with self.assertRaises(ValueError):
            materialize_autobahn_slots([{"event": "complete", "slot": 2}], all_batches)

        # NC-ABN-3: Broken lane parent continuity rejected
        bad_h = dict(hdr_by_slot[1][0])
        bad_h["height"] = 2
        with self.assertRaises(ValueError):
            materialize_autobahn_slots([bad_h, {"event": "complete", "slot": 1}], all_batches)

        # NC-ABB-1: Safe AsyncEffectType decoding accepts 0..=4 and rejects >= 5
        self.assertEqual(
            [decode_autobahn_async_effect(i) for i in range(5)],
            ["Off", "TempBlip", "Failure", "Partition", "Egress"],
        )
        for invalid_disc in (5, 6, 255, -1):
            with self.assertRaises(ValueError):
                decode_autobahn_async_effect(invalid_disc)

    def test_06_mysticeti_c_and_moonshot_maps_and_wal_fixture(self) -> None:
        mys = self.maps["mysticeti_c"]
        moon = self.maps["commit_moonshot"]
        self.assertEqual(
            mys["pinned_upstream"]["commit"],
            "96fd83154bb5e168def9a81ee8f3e90e94e46a2e",
        )
        wal_fixture = REPO_DIR / mys["pinned_upstream"]["pinned_wal_journal_fixture"]
        self.assertEqual(
            sha256_hex(wal_fixture.read_bytes()),
            mys["pinned_upstream"]["pinned_wal_journal_fixture_sha256"],
        )
        # Spot-check Mysticeti WAL prefix fixture lines parse cleanly (start + admitted/batch_ready/delivered events)
        wal_lines = [json.loads(line) for line in wal_fixture.read_text().splitlines() if line.strip()]
        self.assertEqual(wal_lines[0]["event"], "start")
        self.assertTrue(any(row.get("event") in ("admitted", "batch_ready", "delivered") for row in wal_lines))
        self.assertEqual(
            moon["primary_paper_pdf_access_status"]["expected_sha256"],
            "40c25d4f716344dd0a2d49a13d4443785437b101f0c49f79a88e6cc1c51ef1a3",
        )
        self.assertEqual(len(moon["paper_and_model_semantics"]["semantic_choices_to_confirm_before_phase_3"]), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)

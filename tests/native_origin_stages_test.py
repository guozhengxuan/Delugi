"""Origin-local timing joins for the deployed Simple-IT and Autobahn observers."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import remote_native
from baselines.simpleit_remote import MempoolStages

autobahn = remote_native.native.autobahn_cohort
spec = importlib.util.spec_from_file_location("verify_output", ROOT / "core/autobahn/src/verify_output.py")
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


def request(i, admitted, done, batch=None):
    return dict(origin=0, sequence=i, request_id=str(i), scheduled_us=100+i,
                admitted_us=admitted, batch_ready_us=batch, materialized_us=done)


def output(i, round_, at):
    return dict(round=round_, materialized_us=at, transactions=[
        dict(origin=1, sequence=0, request_id="remote", own_credit=False, first_seen=True),
        dict(origin=0, sequence=i, request_id=str(i), own_credit=True, first_seen=True)])


class SimpleIT(unittest.TestCase):
    def test_ancestor_and_descendant_share_decision_only(self):
        trace = MempoolStages(0, "nonce", [
            dict(event="decide", crossed=False),
            dict(event="apply", cuts=[dict(round=4), dict(round=6)],
                 accepted_us=[210, 280], committed_us=400)])
        for row in [request(0, 100, 500, 160), request(1, 130, 530, 180),
                    request(2, 170, 575, 190), request(3, 200, None), request(4, None, None)]:
            trace.request(row)
        trace.output(output(0, 4, 500))
        trace.output(output(1, 6, 530))
        trace.output(output(2, 7, 575))  # missing diagnostic, output still counted
        report = trace.report()
        self.assertEqual(report["covered"], 2)
        self.assertEqual(report["completed"], 3)
        self.assertEqual(report["excluded"], dict(missing_boundary=1, unadmitted=1, unfinished=1))
        self.assertEqual([s["sum_us"] for s in report["stages"]], [110, 150, 310, 230])
        self.assertEqual(report["total_us"], 800)

    def test_reject_misaligned_or_uncredited_output(self):
        trace = MempoolStages(0, "nonce", [])
        trace.request(request(0, 100, 200))
        with self.assertRaisesRegex(ValueError, "no output credit"):
            trace.report()
        with self.assertRaisesRegex(ValueError, "materialization differs"):
            trace.output(output(0, 1, 201))
        with self.assertRaisesRegex(ValueError, "timing vector"):
            MempoolStages(0, "nonce", [dict(event="apply", cuts=[dict(round=1)], accepted_us=[])])


class Autobahn(unittest.TestCase):
    def test_origin_seal_and_first_committed_header(self):
        ledger = dict(cohort_observer="full", window_start_us=100, window_end_us=200,
                      requests=[request(0, 110, 350, 330), request(1, 116, 390, 311),
                                request(2, 120, None), request(3, None, None),
                                dict(request(4, 80, None), scheduled_us=50)],
                      outputs=[dict(request(0, 110, 350), exact_batch_id="a"),
                               dict(request(1, 116, 390), exact_batch_id="b"),
                               dict(origin=1)],
                      batches=[dict(exact_batch_id="a", sealed_us=130),
                               dict(exact_batch_id="b", sealed_us=140)],
                      native_ordered_headers=[dict(batches=["a"], accepted_us=200, committed_us=305),
                                              dict(batches=["b"], committed_us=320),
                                              dict(batches=["a", "b"], accepted_us=350, committed_us=380)])
        report = autobahn.origin_stages(ledger, "autobahn", 0, "nonce")
        self.assertEqual([s["sum_us"] for s in report["stages"]], [20, 70, 105, 45])
        self.assertEqual(report["scheduled"], 4)
        self.assertEqual(report["covered"], 1)
        self.assertEqual(report["excluded"], dict(missing_boundary=1, unadmitted=1, unfinished=1))
        ledger["outputs"].append(ledger["outputs"][0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            autobahn.origin_stages(ledger, "autobahn", 0, "nonce")

    def test_verified_ledger_releases_summary_and_checks_nonce_and_population(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            worker = root / "observer-0/worker-0"
            worker.mkdir(parents=True)
            payload = autobahn.application_payload(0, 0, 25)
            identity = autobahn.request_identity(payload)[-1]
            data = struct.pack("<IQQ", 0, 1, len(payload)) + payload
            digest = hashlib.sha512(data).digest()[:32].hex()
            (worker / f"batch-{digest}.bin").write_bytes(data)
            receipt = autobahn.native_receipts.Receipt([1], 25)
            receipt.output(0, 0, 25, identity, digest, True)
            receipt.batch(digest, len(payload))
            row = dict(request(0, 110, 180), request_id=identity, useful_bytes=25)
            ledger = dict(cohort_observer="full", window_start_us=100, window_end_us=200,
                          requests=[row], outputs=[dict(row, output_index=0, exact_batch_id=digest)],
                          batches=[dict(exact_batch_id=digest, sealed_us=122)],
                          native_ordered_headers=[dict(slot=1, height=1, author="A", header_id="h",
                              parent_id="p", batches=[digest], accepted_us=141, committed_us=162)],
                          contiguous_headers_materialized=1, payload_blocked_headers=0,
                          compact_receipt=receipt.finish())
            protocol = "autobahn-blips"
            report = autobahn.origin_stages(ledger, protocol, 0, "nonce")
            ledger["origin_stages"] = report
            with patch.object(subprocess, "run") as run:
                run.return_value.stdout = f"H 1 1 A h p {digest}\nS 1 2 slow threshold\n"
                verified, _ = verifier.replay("verifier", root, 0, ledger, compact_qc=True)
                proof = {"proof": dict(profile=protocol, replicas=[verified])}
                read = remote_native.proofs.autobahn_stages
                self.assertEqual(read(proof, 0, protocol, "nonce")["total_us"], 70)
                with self.assertRaisesRegex(ValueError, "identity"):
                    read(proof, 0, protocol, "stale")
                report["scheduled"] += 1
                with self.assertRaisesRegex(ValueError, "timing population"):
                    verifier.replay("verifier", root, 0, ledger, compact_qc=True)

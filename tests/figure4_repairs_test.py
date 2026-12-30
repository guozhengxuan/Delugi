"""Offline publication-v2 omission, retry, proxy-response and censoring tests."""
from contextlib import redirect_stdout
import csv
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import figure4_repairs as repairs
from figure4_loss import verify


def key(sender, height=40, digest=0):
    return (struct.pack("<QQQ", sender, height, 32) + bytes([digest]) * 32).hex()


A, B = key(0), key(0, digest=1)


class RepairAudit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / "omission"
        self.folder.mkdir()
        self.fixture(True)

    def fixture(self, loss):
        bit = int(loss)
        (self.folder / "schedule.txt").write_text(f"publication-v2 1000000 2000000 0 {bit} 1 0\n0\n")
        for i in range(20):
            (self.folder / f"replica-{i}.csv").write_text(
                "elapsed_us,sequence,peer,kind,bytes,omitted,key,txs,delay_us,target\n"
                f"1100000,0,{(i+1)%20},OWN_BLOCK,1200,{bit if i==0 else 0},{key(i)},2,0,{int(i==0)}\n")
            (self.folder / f"release-{i}.csv").write_text("elapsed_us,peer,key\n")
        summary = dict(status="passed", publications=True, publication_kind="OWN_BLOCK", sender=0,
                       fault_at_s=1, fault_end_s=2, loss=loss, sessions_at_stop=190,
                       closed_before_stop=0, counts={"all": 100}, omissions=verify(self.folder))
        (self.root / "summary.json").write_text(json.dumps(summary))

    def analyze(self, *events):
        proxy = dict(types=repairs.TYPES, fields=repairs.FIELDS, counts={"all": 100},
                     errors=[], events=events)
        (self.root / "events.json").write_text(json.dumps(proxy))
        return repairs.analyze(self.root)

    def test_exact_response_after_not_found_and_unrelated_traffic(self):
        result = self.analyze(
            [1.102, 0, 4, 1, False, [A]],       # Same block to a different peer.
            [1.15, 1, 2, 2, False, [B]],        # Same height, different digest.
            [1.20, 1, 2, 2, False, [A]],
            [1.22, 2, 1, 1, False, [B]],
            [1.23, 2, 1, 3, False, []],
            [1.24, 2, 1, 3, False, [A]],
            [1.25, 5, 2, 2, False, [A]],       # Another requester's repair.
            [1.26, 2, 5, 1, False, [A]],
            [1.27, 2, 5, 3, False, []],
            [1.3, 1, 3, 2, False, [B, A]],
            [1.31, 4, 1, 1, False, [A]],       # Wrong responder.
            [1.4, 3, 1, 1, False, [A]],
            [1.5, 3, 1, 3, False, [B]])
        row, = result["copies"]
        self.assertEqual((row["request_count"], row["not_found_count"], row["pending_count"]), (2, 1, 0))
        self.assertEqual((row["unmatched_blocks"], row["responder"], row["state"]), (1, 3, "matched_response"))
        self.assertEqual(row["matched_request_to_response_us"], 100000)
        self.assertEqual(row["first_request_to_response_us"], 200000)
        self.assertEqual(row["drop_to_response_upper_us"], 300000)
        self.assertEqual(row["other_copy_to_first_request_us"], 98000)
        self.assertEqual(result["copies_with_response"], 1)

    def test_censored_and_unsolicited_are_not_zero_latency(self):
        for expected, events in (
            ("no_request_observed", [[1.4, 0, 1, 1, False, [A]]]),
            ("open_request", [[1.2, 1, 3, 2, False, [A]], [1.4, 3, 1, 1, False, [A]]]),
            ("not_found", [[1.2, 1, 3, 2, False, [A]], [1.4, 3, 1, 3, False, [A]]])):
            with self.subTest(expected):
                row, = self.analyze(*events)["copies"]
                self.assertEqual(row["state"], expected)
                self.assertIsNone(row["first_response_proxy_us"])
                self.assertIsNone(row["matched_request_to_response_us"])

    def test_reject_ledger_and_proxy_inconsistencies(self):
        for events in ([[1.4, 2, 1, 1, True, [A]]],
                       [[1.4, 2, 1, 3, False, []]],
                       [[1.4, 2, 1, 1, False, [A[:-2]]]],
                       [[1.2, 1, 3, 2, False, [A]], [1.3, 3, 1, 3, False, []]]):
            with self.assertRaises(ValueError):
                self.analyze(*events)
        ledger = self.folder / "replica-0.csv"
        ledger.write_text(ledger.read_text().replace("1200,1,", "1200,0,"))
        with self.assertRaisesRegex(ValueError, "publication decision"):
            self.analyze()

    def test_zero_loss_and_csv(self):
        self.fixture(False)
        self.assertEqual(self.analyze()["copies"], [])
        with patch.object(sys, "argv", ["figure4_repairs.py", str(self.root), "--csv"]):
            with redirect_stdout(io.StringIO()) as out:
                repairs.main()
        self.assertEqual(list(csv.reader(io.StringIO(out.getvalue()))), [list(repairs.COLUMNS)])

"""Check the signed replay cohort and the denominator used for compact PoA savings."""
import csv
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import poa_fixtures as fixtures
import poa_replay as replay


def load(lock):
    path = ROOT / "benchmark" / "fixtures" / "compact-poa" / f"{lock}.csv"
    with path.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    for row in rows:
        for key in ("round", "n", "m", "U"):
            row[key] = int(row[key])
        for field in ("sizes", "forms", "encode_ns", "decode_ns"):
            parse = str if field == "forms" else int
            row[field] = [parse(row.pop(f"{field}_{arm}")) for arm in replay.MODES]
        row["eligible"] = [row[f"{kind}_under_cap"] == "True" for kind in ("raw", "structured")]
    return rows


class SignedProposalReplay(unittest.TestCase):
    def test_checked_results_match_both_pins(self):
        expected = fixtures.manifest(fixtures.PROFILES)
        for lock, baseline in [("unified", 844638), ("root", 844836)]:
            rows = load(lock)
            replay.check(rows, expected)
            groups = dict(replay.summarize(rows))
            self.assertEqual(groups["historical"]["bytes"]["Z"], baseline)
            self.assertEqual(groups["holdout"]["count"], 64)
            self.assertEqual(groups["holdout/committee/31"]["count"], 32)
            self.assertEqual(groups["holdout/committee/50"]["count"], 32)
            self.assertEqual(groups["stress"]["count"], 2)
            self.assertEqual(groups["holdout/zstd_cap/both"]["count"], 64)
            if lock == "unified":
                self.assertAlmostEqual(groups["holdout"]["pz_vs_z"], 1 - 1294177 / 1311665)

    def test_rejects_selection_and_identity_drift(self):
        rows = load("unified")
        expected = fixtures.manifest(fixtures.PROFILES)
        for changed in (rows[:-1], [*rows, rows[0]], [dict(rows[0], U=0), *rows[1:]],
                        [dict(rows[0], sha256="00"*32), *rows[1:]]):
            with self.assertRaises(ValueError):
                replay.check(changed, expected)

    def test_ratio_of_sums_keeps_losses_and_fallbacks(self):
        a, b = load("unified")[:2]
        a.update(sizes=[100, 20, 60, 30], forms=["R", "Z", "P", "PZ"])
        b.update(sizes=[1000, 1000, 800, 800], forms=["R", "R", "P", "P"])
        result = replay.summary([a, b])
        self.assertEqual(result["fallbacks"], {"Z": 1, "P": 0, "PZ": 1})
        self.assertAlmostEqual(result["pz_vs_z"], 1 - 830 / 1020)
        self.assertEqual(result["pz_wins"], 1)

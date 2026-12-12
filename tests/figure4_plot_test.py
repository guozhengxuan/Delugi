"""Check the measurement boundary and unfinished-work accounting."""
from pathlib import Path
import sys
import json
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from figure4_plot import summarize, US, block_repairs


class PlotTests(unittest.TestCase):
    def test_admission_and_output_windows_differ(self):
        rows = [(59 * US, 60 * US), (60 * US, 100 * US),
                (61 * US, None), (99 * US, 103 * US), (None, None)]
        prior = summarize(rows, 0, 60)
        self.assertEqual((prior["admitted"], prior["outputs"], prior["completed"]), (1, 0, 1))
        loss = summarize(rows, 60, 100)
        self.assertEqual((loss["outputs"], loss["output_tps"]), (1, 1 / 40))
        self.assertEqual((loss["admitted"], loss["completed"], loss["unfinished"]), (3, 2, 1))
        self.assertEqual((loss["p50_ms"], loss["p95_ms"]), (4000, 40000))
        self.assertEqual((loss["p50_lower_ms"], loss["p50_upper_ms"]), (4000, 40000))

    def test_repair_matches_recipient_and_reference(self):
        frames = [
            [60, 0, 2, 1, True, ["a"]],
            [61, 3, 0, 2, False, ["a"]],
            [62, 2, 0, 2, False, ["b"]],
            [78, 2, 4, 2, False, ["b", "a"]],
            [79, 4, 2, 1, False, ["a"]],
            [80, 0, 2, 1, True, ["z"]],
        ]
        with TemporaryDirectory() as tmp:
            events = Path(tmp)/"events.json"
            events.write_text(json.dumps({"events": frames}))
            actual = block_repairs(events)
        self.assertEqual(len(actual), 2)
        self.assertEqual(actual[0]["request_wait_s"], 18)
        self.assertEqual(actual[0]["replacement_send_s"], 79)
        self.assertIsNone(actual[1]["request_wait_s"])

    def test_no_latency_for_unfinished_outputs(self):
        report = summarize([(US, None), (US, None)], 0, 5)
        self.assertEqual(report["output_tps"], 0)
        self.assertIsNone(report["p50_ms"])
        self.assertIsNone(report["p50_upper_ms"])
        report = summarize([], 0, 5)
        self.assertIsNone(report["p50_ms"])
        self.assertIsNone(report["p50_lower_ms"])


if __name__ == "__main__":
    unittest.main()

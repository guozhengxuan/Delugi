"""Figure 4 Delugi settings and bounded origin extraction, without sockets."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import figure4_delugi as run


class FakeCohort:
    def __init__(self):
        self.config = {"instance": [0] * 32, "sustained": run.workload(6)}
        self.manifest = {
            "signer": 0, "signature": [0] * 64,
            "body": {"origin": 0, "instance": self.config["instance"],
                     "rate_per_second": 180, "count": 1080, "useful_bytes": 250,
                     "identity_version": 3, "origins": list(range(20)), "total_rate": 3600,
                     "start_elapsed_us": 2_000_000}}
        self.entries = [
            {"sequence": seq, "origin": 0, "scheduled_us": 2_000_000 + seq * 20_000_000 // 3600,
             "useful_bytes": 250, "admitted_us": None, "materialized_us": None}
            for seq in range(1080)]
        self.entries[0].update(admitted_us=2_000_500, materialized_us=2_150_500)
        self.entries[-1].update(admitted_us=7_995_000)
        self.snapshot = {"elapsed_us": 9_000_000, "load": {
            "start_elapsed_us": 2_000_000, "admitted": 2, "completed": 1, "latency_sum_us": 150_000}}

    def request(self, member, kind, *, offset, limit):
        if kind != "cohort" or member != 0 or limit > 1024:
            raise ValueError("unexpected control command")
        return {"reply": {"data": {
            "manifest": self.manifest, "replica": member, "total": len(self.entries),
            "entries": self.entries[offset:offset + limit],
            "next_offset": offset + limit if offset + limit < len(self.entries) else None}}}


class DelugiFigure4Tests(unittest.TestCase):
    def test_settings(self):
        regions, places, matrix = run.regional_matrix()
        self.assertEqual(regions[places[0]], "Singapore")
        self.assertEqual(places, [0, 1, 2, 3] * 5)
        self.assertEqual(matrix[0], [0, 79.5, 91, 32.2] + [1, 79.5, 91, 32.2] * 4)
        self.assertEqual(matrix, list(map(list, zip(*matrix))))
        config = run.workload(100)
        self.assertEqual(config["measurement_ms"] * config["total_rate"] // 1000, 360_000)
        self.assertEqual(config["transaction_bytes"], config["useful_bytes"] + 60)

    def test_batch_interval_and_rate(self):
        config = run.workload(100, rate=2400, batch_ms=150)
        self.assertEqual((config["batch_ms"], config["rate_per_replica"]), (150, 120))
        for rate, interval in ((3601, 10), (3599, 10), (0, 10), (3600, 0), (3600, 1001)):
            with self.subTest(rate=rate, interval=interval), self.assertRaises(ValueError):
                run.workload(100, rate, interval)

    def test_routes_and_owned_processes_sampled(self):
        proxy = SimpleNamespace(records=[{"closed": False}], egress=[SimpleNamespace(bytes=31)])
        children = [SimpleNamespace(process=SimpleNamespace(pid=5))]
        with TemporaryDirectory() as root, patch.object(run.subprocess, "check_output", return_value="5 2100"):
            sample = run.resource_sample(children, Path(root), proxy)
            self.assertEqual(sample["owned_rss_bytes"], 2100 * 1024)
            self.assertEqual(sample["sender_bytes"], [31])
            self.assertEqual(sample["open_connections"], 1)
            proxy.records[0]["closed"] = True
            with self.assertRaises(RuntimeError):
                run.resource_sample(children, Path(root), proxy)

    def test_origin_timestamps_keep_missing_rows_and_use_load_clock(self):
        controller = FakeCohort()
        entries, _ = run.collect_origin(controller, 0, controller.snapshot)
        self.assertEqual(len(entries), 1080)
        self.assertEqual(entries[0], (0, 500, 150_500))
        self.assertEqual(entries[1], (0, None, None))
        self.assertEqual(entries[-1], (0, 5_995_000, None))

    def test_reject_mismatched_ledger_or_clock(self):
        for mutation in ({"origin": 1}, {"materialized_us": 1},
                         {"admitted_us": None}, {"materialized_us": 2_150_499}):
            controller = FakeCohort()
            controller.entries[0].update(mutation)
            with self.subTest(mutation=mutation), self.assertRaises(AssertionError):
                run.collect_origin(controller, 0, controller.snapshot)


if __name__ == "__main__":
    unittest.main()

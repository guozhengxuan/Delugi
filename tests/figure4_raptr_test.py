"""Check the diagnostic Raptr profile and origin-credit boundaries offline."""
import csv
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import figure4_raptr as run


class Figure4Raptr(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        self.peers = [f"127.0.0.1:{12000 + i}" for i in range(20)]

    def test_load_and_routes(self):
        config = run.config_for(self.directory, self.peers, 3600, 100, 21)
        self.assertEqual(config["finite_workload"]["counts"], [18000] * 20)
        self.assertEqual(config["finite_workload"]["useful_bytes"], 30)
        self.assertEqual(config["delta_ms"], 200)
        self.assertEqual(config["drain_ms"], 21000)
        self.assertEqual(config["quorum_store"]["sender_max_batch_txns"], 450)
        self.assertEqual(config["quorum_store"]["batch_generation_poll_interval_ms"], 150)
        for i in range(20):
            route = [f"127.0.0.1:{14000 + 20 * i + j}" for j in range(20)]
            ports = run.route_ports(self.peers, route, i).split(",")
            self.assertEqual(ports, [f"{12000 + j}={14000 + 20 * i + j}" for j in range(20) if j != i])
        for peers, rate, duration, drain in (
                (["10.0.0.1:8000"] + self.peers[1:], 3600, 100, 21),
                (self.peers[:-1], 3600, 100, 21),
                (self.peers, 3599, 100, 21),
                (self.peers, 3600, 101, 21),
                (self.peers, 3600, 100, 22)):
            with self.assertRaises(ValueError):
                run.config_for(self.directory, peers, rate, duration, drain)

    def test_optional_per_author_memory_quota(self):
        args = self.directory, self.peers, 3600, 20, 8
        before = run.config_for(*args)["quorum_store"]
        self.assertNotIn("memory_quota", before)
        self.assertEqual(run.config_for(*args, 131072)["quorum_store"],
                         dict(before, memory_quota=131072))
        self.assertEqual(run.config_for(*args)["quorum_store"], before)
        for invalid in (True, 0, -1, 300_000_001):
            with self.assertRaisesRegex(ValueError, "memory quota"):
                run.config_for(*args, invalid)

    def test_build_binding(self):
        node = self.directory / "raptr-shared-node"
        verifier = self.directory / "raptr-local-figure4-verify"
        node.write_bytes(b"node")
        verifier.write_bytes(b"verifier")
        receipt = {"format": "raptr-local-figure4-v1", "sha256": run.native.sha256(node),
                   "verifier_sha256": run.native.sha256(verifier)}
        run.native.atomic_json(self.directory / "raptr-local-figure4.json", receipt)
        self.assertEqual(run.check_build(node), (verifier, receipt))
        verifier.write_bytes(b"unexpected")
        with self.assertRaises(ValueError):
            run.check_build(node)

    def test_payload_ratio_counts_remote_writes(self):
        for i in run.MEMBERS:
            peers = {str(j): {"written_categories": {"payload_bytes": 620}, "retries": 1}
                     for j in run.MEMBERS if i != j}
            path = self.directory / f"replicas/node-{i}/final.json"
            path.parent.mkdir(parents=True)
            run.native.atomic_json(path, {"body": {"counts": {"admitted": 1},
                                                   "transport": {"peers": peers}}})
        result = run.payload_amplification(self.directory)
        self.assertEqual(result["ratio"], 2)
        self.assertEqual(result["transport_retries"], 380)

    def test_origin_output_and_unfinished_rows(self):
        body = {"id": 5, "status": "completed", "epoch_us": 100, "deadline_us": 200,
                "freeze_us": 201, "counts": {"admitted": 2, "origin_completed": 1}}
        run.native.atomic_json(self.directory / "final.json", {"body": body})
        run.native.atomic_json(self.directory / "effective-profile.json",
                               {"quorum_store": dict(run.QS, opt_qs_minimum_batch_age_usecs=30000)})
        planned, requests = [], []
        for seq, admission in enumerate([110, 115, None]):
            payload = bytes([seq]) * 310
            row = {"sequence": seq, "request_id": hashlib.sha256(payload).hexdigest(), "useful_bytes": 30}
            planned.append(dict(row, native_transaction_bcs_hex=payload.hex()))
            requests.append(dict(row, admitted_us=admission, first_materialized_us=150 if not seq else None))
        transaction = {"request_id": planned[0]["request_id"], "origin": 5, "eligible": True,
                       "first_seen": True, "own_credit": True}
        section = {"ordinal": 0, "append_us": 150, "block": {}, "section": {},
                   "batches": [{"key": {}, "native_info_bcs_hex": "", "transactions": [transaction]}]}

        def reduce():
            for name, rows in (("planned", planned), ("requests", requests), ("output", [section])):
                (self.directory / f"{name}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
            output = io.StringIO()
            _, stats = run.collect_origin(csv.writer(output), self.directory, 5, 100, 200, 3)
            return list(csv.reader(output.getvalue().splitlines())), stats

        rows, stats = reduce()
        self.assertEqual(rows, [["5", "10", "50"], ["5", "15", ""], ["5", "", ""]])
        self.assertEqual(stats, {"planned": 3, "admitted": 2, "completed": 1, "mean_latency_ms": .04})
        with self.assertRaisesRegex(ValueError, "memory quota"):
            run.collect_origin(None, self.directory, 5, 100, 200, 3, 131072)
        section["append_us"] = 151
        with self.assertRaisesRegex(ValueError, "origin credit"):
            reduce()
        section["append_us"] = 150
        planned[1]["native_transaction_bcs_hex"] += "00"
        with self.assertRaisesRegex(ValueError, "size mismatch"):
            reduce()


if __name__ == "__main__":
    unittest.main()

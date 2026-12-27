"""Controller fixtures for the local Moonshot + Simple-IT hybrid, not native evidence."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import run_moonshot_local as moonshot


def settings(**options):
    defaults = dict(nodes=4, rate=4, duration_ms=1000, drain_ms=5000,
                    useful_bytes=25, delta_ms=100, dissemination="simpleit")
    return moonshot.controls(**(defaults | options))


class MoonshotLaneTests(unittest.TestCase):
    run_id = "ab" * 32
    members = [f"{i:064x}" for i in (3, 1, 2, 4)]

    def test_local_options_and_bounds(self):
        self.assertEqual(settings(nodes=31)["lanes"], dict(batch_bytes=65536, delay_ms=0, queue_capacity=4096))
        self.assertEqual(settings(lane_queue_capacity=32)["lanes"]["queue_capacity"], 32)
        self.assertEqual(settings(lane_batch_bytes=77, lane_delay_ms=1000)["lanes"],
                         dict(batch_bytes=77, delay_ms=1000, queue_capacity=4096))
        for count in (0, 1, 2, 3):
            self.assertEqual(settings(lane_verification_workers=count)["lanes"]["verification_workers"], count)
        for opts in (dict(lane_queue_capacity=0), dict(lane_queue_capacity=True), dict(lane_queue_capacity=1000001),
                     dict(dissemination="shared", lane_queue_capacity=10),
                     dict(lane_verification_workers=4), dict(lane_verification_workers=False),
                     dict(dissemination="shared", lane_verification_workers=1), dict(nodes=34), dict(nodes=50), dict(drain_ms=0), dict(case="silent-first-leader"),
                     dict(lane_batch_bytes=76), dict(lane_batch_bytes=1024**2 + 1), dict(lane_delay_ms=-1),
                     dict(lane_delay_ms=1001), dict(lane_delay_ms=True), dict(forward_interval_ms=1),
                     dict(max_block_txs=1), dict(max_block_bytes=207),
                     dict(max_block_bytes=1024, max_wire_bytes=65536), dict(dissemination="local", lane_batch_bytes=1024),
                     dict(dissemination="shared", lane_delay_ms=0)):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                settings(**opts)
        with self.assertRaisesRegex(ValueError, "--replica-summary"):
            moonshot.run(None, None, settings())
        with self.assertRaisesRegex(ValueError, "local only"):
            moonshot.native_configuration(settings(), None, self.run_id, [], [], [], relative_paths=True)

    def test_bind_fresh_keys_and_reject_replaced_public_or_insecure_share(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            keys = directory / "keys"
            keys.mkdir()
            public = keys / "threshold-public.json"
            public.write_text(json.dumps(dict(schema=moonshot.LANE_SCHEMA, members=sorted(self.members))))
            public.chmod(0o600)
            fingerprint = moonshot.digest(public)
            for member in self.members:
                secret = keys / f"threshold-{member}.json"
                secret.write_text(json.dumps(dict(schema=moonshot.LANE_SCHEMA, signer=member,
                                                  public_sha256=fingerprint)))
                secret.chmod(0o600)
            original = settings()
            bound = moonshot.bind_lane_keys(keys, self.members, original)
            self.assertNotIn("public_sha256", original["lanes"])
            args = (bound, directory, self.run_id, self.members, list("abcd"),
                    moonshot.write_ingress(directory, self.run_id, bound))
            cfg = moonshot.native_configuration(*args)
            self.assertEqual(cfg["lanes"], dict(public_sha256=fingerprint, batch_bytes=65536, delay_ms=0, queue_capacity=4096))
            self.assertEqual(cfg["dissemination"], "simpleit")
            self.assertNotIn("forward_interval_ms", cfg)
            secret.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "0600"):
                moonshot.bind_lane_keys(keys, self.members, original)
            secret.chmod(0o600)
            public.write_bytes(public.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "identity"):
                moonshot.bind_lane_keys(keys, self.members, original)
            with self.assertRaisesRegex(ValueError, "public key changed"):
                moonshot.native_configuration(*args)

    def metrics(self, replica):
        counters = dict(sign=0, verify_share=0, combine=0, verify_certificate=0)
        crypto = dict(schema="autobahn-threshold-v1", public_sha256="cd" * 32,
                      signer=self.members[replica], phases=dict(availability=counters, prepare=counters))
        return dict(headers=0, votes=0, cuts=0, expanded=0, repairs=0, crypto=crypto, batches=[])

    def test_lane_progress_does_not_count_shutdown_work(self):
        batches = [dict(requests=1, created_us=3, certified_us=4),
                   dict(requests=2, created_us=5, certified_us=7),
                   dict(requests=1, created_us=8, certified_us=None)]
        self.assertEqual(moonshot.lane_progress(batches, [1, 2, 3, 4, 5], 5),
                         dict(batched=3, unbatched=2, locally_certified=1, batched_after_cutoff=1))
        with self.assertRaises(ValueError):
            moonshot.lane_progress(batches, [1, 2, 6, 7], 5)

    def test_zero_counters_valid_but_no_mislabelled_evidence(self):
        lanes = dict(public_sha256="cd" * 32)
        metrics = self.metrics(0)
        moonshot.check_lane_metrics(metrics, self.members[0], lanes)
        bounded = dict(lanes, queue_capacity=4)
        valid = dict(metrics, peak_queued=4, limit_drops=0, unresolved_lookahead=0)
        moonshot.check_lane_metrics(valid, self.members[0], bounded)
        for bad in (metrics, dict(valid, peak_queued=5), dict(valid, unresolved_lookahead=1)):
            with self.assertRaises(ValueError):
                moonshot.check_lane_metrics(bad, self.members[0], bounded)
        with self.assertRaisesRegex(ValueError, "capacity exceeded"):
            moonshot.check_lane_metrics(dict(metrics, limit_drops=1), self.members[0], lanes)
        for bad in (None, self.metrics(1), dict(metrics, votes=-1), dict(metrics, cuts=False),
                    dict(metrics, crypto=dict(metrics["crypto"], public_sha256="de" * 32)),
                    dict(metrics, crypto=dict(metrics["crypto"], phases={}))):
            with self.assertRaises(ValueError):
                moonshot.check_lane_metrics(bad, self.members[0], lanes)

    def reduce(self, directory, *, completed, omit_metrics=False):
        config = settings()
        config["lanes"]["public_sha256"] = "cd" * 32
        ingress = moonshot.write_ingress(directory, self.run_id, config)
        requests = [json.loads(Path(item["path"]).read_text()) for item in ingress]
        arm = dict(epoch_us=100, measurement_end_us=1_000_100, freeze_us=6_000_100, run_id=self.run_id)
        windows = {}
        for phase, stamp in zip(("before", "after", "after_shutdown"), (100, 1_000_100, 6_000_100)):
            windows[phase] = dict(target_us=stamp, sample_start_us=stamp, sample_end_us=stamp,
                                  counters=dict(peers={}, data_bytes_read=stamp))
        receipts = {}
        for i, request in enumerate(requests):
            folder = directory / f"observer-{i}"
            folder.mkdir()
            ledger = folder / "output.jsonl"
            final = folder / "final.json"
            admitted = [request["offset_us"] + 101]
            body = dict(run_id=self.run_id, observer=i, active=True, public_key=self.members[i],
                        finalized_us=6_000_200, measurements=dict(admitted_us=admitted, traffic_windows=windows))
            if not omit_metrics:
                body["lane_metrics"] = dict(self.metrics(i), peak_queued=1, limit_drops=0, unresolved_lookahead=0)
            final.write_text(json.dumps(dict(body=body)))
            if completed:
                row = dict(run_id=self.run_id, ordinal=0, view=1, block_id="ef" * 32,
                           request_ids=[r["request_id"] for r in requests],
                           observed_us=950_000, commit_us=900_000)
                if i == 0:
                    row.update(proposal_us=820_000, selection=dict(start_us=800_000, pending=1))
                elif i != 3:  # One recovered ancestor lacks a validated proposal.
                    row["validated_proposal_us"] = 850_000
                ledger.write_text(json.dumps(row) + "\n")
            else:
                ledger.write_bytes(b"")
            receipts[str(i)] = dict(admitted=1, blocks=int(completed), output_sha256=moonshot.digest(ledger),
                                    final_sha256=moonshot.digest(final))
        return moonshot.reduce_local_replicas(directory, self.run_id, config, arm, ingress, receipts)

    def test_expanded_tips_are_not_inline_entries_or_remote_timestamps(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.reduce(Path(tmp), completed=True)
        cohort = result["reduction"]["cohort"]
        self.assertEqual((cohort["completed"], cohort["window"]["unique_completion_tps"]), (4, 4))
        stages = result["origin_stages"]
        own = stages[0]["leader_path"]
        self.assertEqual((own["own_expanded_requests"], own["peak_pending_tips"]), (4, 1))
        self.assertNotIn("capacity_entries", own)
        self.assertEqual(stages[1]["stages"][0]["sum_us"], 850_000 - 250_101)
        self.assertEqual(stages[1]["simpleit_dissemination"]["other_proposer_validated"], 1)
        self.assertEqual(stages[3]["excluded"], {"missing_boundary": 1})
        self.assertEqual(sum(r["covered"] for r in stages), 3)
        self.assertEqual(result["reduction"]["traffic"]["2"]["lane_metrics"],
                         dict(self.metrics(2), peak_queued=1, limit_drops=0, unresolved_lookahead=0))

    def test_no_output_keeps_censoring_and_requires_native_lane_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.reduce(Path(tmp), completed=False)
        cohort = result["reduction"]["cohort"]
        self.assertEqual((cohort["admitted_unfinished"], cohort["completed"]), (4, 0))
        self.assertEqual(cohort["admission_to_output"]["p50"]["status"], "censored")
        self.assertTrue(all(r["excluded"] == {"unfinished": 1} for r in result["origin_stages"]))
        with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(ValueError, "mode mismatch"):
            self.reduce(Path(tmp), completed=False, omit_metrics=True)

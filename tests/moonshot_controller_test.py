"""Pure controller tests. These produce no native campaign evidence."""
import hashlib
import json
from pathlib import Path
import tempfile
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from run_moonshot_local import (
    LeaderDiagnostics, check_native_proof_counts, controls, native_configuration, reduce_verified_ledgers,
    scheduled_request, stage_report, write_ingress,
)
from sweep_results import local_result


class MoonshotControllerTests(unittest.TestCase):
    def test_remote_inclusion_uses_verified_observer_boundary_and_counts_repair_only(self):
        settings = controls(4, 12, 1000, 100, 25, 100, dissemination="shared")
        diag = LeaderDiagnostics(2, settings, {"epoch_us": 10, "measurement_end_us": 110})
        row = dict(view=1, validated_proposal_us=40, commit_us=50, observed_us=60, request_ids=["a"])
        repaired = dict(view=2, commit_us=75, observed_us=80, request_ids=["b"])
        diag.block(row)
        diag.block(repaired)
        samples = [(15, 60, diag.request(row, 15), 50), (20, 80, diag.request(repaired, 20), 75)]
        report = stage_report(2, "run", samples, None, diag)
        self.assertEqual((report["covered"], report["completed"]), (1, 2))
        self.assertEqual(report["excluded"], {"missing_boundary": 1})
        self.assertEqual([s["sum_us"] for s in report["stages"]], [25, 10, 10])
        self.assertEqual(report["shared_dissemination"]["other_proposer"], 2)
        self.assertEqual(report["shared_dissemination"]["other_proposer_validated"], 1)
        self.assertNotIn("leader_path", report)
        for bad in (dict(row, view=3), dict(row, validated_proposal_us=11),
                    dict(row, proposal_us=37), dict(row, validated_proposal_us=55)):
            with self.assertRaisesRegex(ValueError, "remote proposal"):
                diag.request(bad, 15)

    def test_leader_path_uses_local_clock_and_charged_entries(self):
        # Two 85-byte entries fit. A byte remainder is not another slot.
        settings = controls(4, 12, 1000, 100, 25, 100, max_block_bytes=171)
        arm = {"epoch_us": 10, "measurement_end_us": 110}
        diag = LeaderDiagnostics(0, settings, arm)
        own = dict(view=1, selection=dict(start_us=30, pending=3), proposal_us=40,
                   commit_us=50, observed_us=60, request_ids=["a", "b"])
        diag.block(own)
        for admission in (15, 25):
            diag.request(own, admission)
        diag.block(dict(view=2, observed_us=80, request_ids=["c"]))
        # At exactly the window end, the next own block is in drain.
        diag.block(dict(view=5, selection=dict(start_us=110, pending=0), proposal_us=112,
                        commit_us=130, observed_us=140, request_ids=[]))
        rows = [(15, 60, 40, 50), (25, 60, 40, 50), (26, None, None, None)]
        report = stage_report(0, "run", rows, None, diag)
        path = report["leader_path"]
        self.assertEqual(path["covered"], 2)
        self.assertEqual(path["queue_and_rotation_sum_us"], 20)
        self.assertEqual(path["construction_and_signing_sum_us"], 20)
        self.assertEqual(report["stages"][0]["sum_us"], 40)
        self.assertEqual(path["block_build_sign_sum_us"], 12)
        self.assertEqual((path["entry_bytes"], path["capacity_entries"]), (85, 2))
        self.assertEqual((path["own_blocks"], path["own_selected_in_window"]), (2, 1))
        self.assertEqual((path["own_empty"], path["own_full"], path["peak_pending"]), (1, 1, 3))
        self.assertEqual((path["observer_window_blocks"], path["observer_window_span_us"]), (2, 20))
        self.assertEqual(report["excluded"], {"unfinished": 1})
        with tempfile.TemporaryDirectory() as temp:
            manifest = dict(status="verified", stage_run_id="run", origin_stages=[report],
                            controls=settings, reduction=dict(cohort=dict(scheduled=3)))
            (Path(temp) / "manifest.json").write_text(json.dumps(manifest))
            result = local_result("commit-moonshot", temp)
            self.assertEqual(result["origin_stages"][0]["leader_path"], path)

    def test_leader_path_rejects_impossible_boundaries_and_keeps_historical_rows(self):
        settings = self.settings("healthy")
        arm = {"epoch_us": 10, "measurement_end_us": 110}
        own = dict(view=1, selection=dict(start_us=30, pending=1), proposal_us=40,
                   commit_us=50, observed_us=60, request_ids=["x"])
        for bad in (dict(own, view=2), dict(own, proposal_us=29), dict(own, commit_us=61),
                    dict(own, selection=dict(start_us=30, pending=0))):
            with self.assertRaisesRegex(ValueError, "selection"):
                LeaderDiagnostics(0, settings, arm).block(bad)
        diag = LeaderDiagnostics(0, settings, arm)
        with self.assertRaisesRegex(ValueError, "before admission"):
            diag.request(own, 31)
        historical = dict(own)
        del historical["selection"]
        diag.block(historical)
        diag.request(historical, 10)
        rows = [(10, 60, 40, 50)]
        self.assertEqual(stage_report(0, "run", rows, None, diag), stage_report(0, "run", rows, None))

    def settings(self, case, nodes=4):
        return controls(nodes, 37, 2000, 1000, 3, 100, 32, case)

    def test_paper_committee_thresholds(self):
        for n in (4, 10):
            settings = self.settings("healthy", n)
            self.assertEqual(settings["quorum"], 2 * settings["f"] + 1)
        extended = self.settings("healthy", 50)
        self.assertEqual((extended["f"], extended["quorum"]), (16, 34))
        for n in (5, 6, 47, 48):
            with self.assertRaisesRegex(ValueError, "committee of 3f"):
                self.settings("healthy", n)

    def test_transport_controls_reach_native_config(self):
        args = (4, 37, 2000, 1000, 8, 100, 32, "healthy")
        overrides = {"connect_timeout_ms": 3000, "max_inflight_frames": 12}
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            settings = controls(*args, view_timeout_multiplier=4, transport=overrides, max_wire_bytes=65536)
            ingress = write_ingress(d, "ab" * 32, settings)
            cfg = native_configuration(settings, d, "ab" * 32, list("abcd"), list("wxyz"), ingress)
            self.assertEqual(cfg["transport"], overrides)
            self.assertEqual(cfg["max_wire_bytes"], 65536)
            self.assertEqual(cfg["view_timeout_multiplier"], 4)
        for too_small_or_large in (65535, 2**32 - 85):
            with self.assertRaises(ValueError):
                controls(*args, max_wire_bytes=too_small_or_large)
        with self.assertRaises(ValueError):
            controls(*args, transport={"unsupported": 66})

    def test_shared_forwarding_is_opt_in_and_keeps_local_configuration_unchanged(self):
        args = (4, 8, 1000, 1000, 25, 100)
        run = "ab" * 32
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            original = controls(*args)
            ingress = write_ingress(directory, run, original)

            def config(settings):
                return native_configuration(settings, directory, run, list("abcd"), list("wxyz"),
                                            ingress, relative_paths=True)

            legacy = config(original)
            self.assertEqual(controls(*args, dissemination="local"), original)
            for record in (original, legacy):
                self.assertNotIn("dissemination", record)
                self.assertNotIn("forward_interval_ms", record)
            for interval in (None, 1, 1000):
                settings = controls(*args, dissemination="shared", forward_interval_ms=interval)
                fields = dict(dissemination="shared", forward_interval_ms=interval or 10)
                self.assertEqual(settings, dict(original, **fields))
                self.assertEqual(config(settings), dict(legacy, **fields))

    def test_forwarding_requires_shared_mode_and_an_integer_interval(self):
        invalid = [{"dissemination": None}, {"dissemination": "gossip"},
                   {"forward_interval_ms": 10}, {"dissemination": "local", "forward_interval_ms": 1}]
        invalid.extend(dict(dissemination="shared", forward_interval_ms=x)
                       for x in (True, "10", 2.5, 0, -1, 1001))
        for options in invalid:
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "Moonshot"):
                controls(4, 8, 1000, 1000, 25, 100, **options)

    def test_byte_limit_survives_native_configuration_without_a_count_ceiling(self):
        with tempfile.TemporaryDirectory() as temp:
            for options, key, value in [
                ({}, "max_block_bytes", 1 << 20),
                ({"max_block_bytes": 85}, "max_block_bytes", 85),
                ({"max_block_txs": 128}, "max_block_txs", 128),
            ]:
                d = Path(temp) / str(value)
                d.mkdir()
                settings = controls(4, 4, 1000, 0, 25, 100, **options)
                ingress = write_ingress(d, "ab" * 32, settings)
                cfg = native_configuration(settings, d, "ab" * 32, list("abcd"), list("wxyz"), ingress)
                self.assertEqual(cfg[key], value)
                self.assertEqual(set(cfg) & {"max_block_bytes", "max_block_txs"}, {key})

    def test_byte_budget_must_fit_one_request_and_allow_the_fallback_proof(self):
        for n, reserve in ((4, 2316), (50, 200852)):
            args = (n, 100, 1000, 0, 25, 100)
            limit = (4 << 20) - reserve
            settings = controls(*args, max_block_bytes=limit)
            self.assertEqual(settings["max_block_bytes"], limit)
            for options in ({"max_block_bytes": 84}, {"max_block_bytes": True},
                            {"max_block_bytes": limit + 1}, {"max_block_bytes": 85, "max_block_txs": 1},
                            {"max_block_txs": limit // 85 + 1}):
                with self.subTest(n=n, options=options), self.assertRaises(ValueError):
                    controls(*args, **options)
        for key, minimum in (("max_inflight_bytes", (4 << 20) + 89),
                             ("max_outstanding_bytes", 49 * ((4 << 20) + 89)),
                             ("max_read_buffer_bytes", (4 << 20) + 85),
                             ("max_inbox_bytes", 4 << 20)):
            with self.subTest(key=key):
                controls(50, 100, 1000, 0, 25, 100, transport={key: minimum})
                with self.assertRaisesRegex(ValueError, key):
                    controls(50, 100, 1000, 0, 25, 100, transport={key: minimum - 1})

    def test_exact_interleaved_offered_arrivals(self):
        for case, counts in [("healthy", [19, 19, 18, 18]), ("silent-first-leader", [0, 25, 25, 24])]:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                settings = self.settings(case)
                run = "df" * 32
                inputs = write_ingress(Path(temp), run, settings)
                self.assertEqual([entry["count"] for entry in inputs], counts)
                rows = []
                for file in inputs:
                    content = Path(file["path"]).read_bytes()
                    self.assertEqual(hashlib.sha256(content).hexdigest(), file["sha256"])
                    rows.extend(map(json.loads, content.splitlines()))
                ordered = sorted(rows, key=lambda row: row["offset_us"])
                self.assertEqual([row["offset_us"] for row in ordered], [i * 1_000_000 // 37 for i in range(74)])
                self.assertEqual(len({row["request_id"] for row in ordered}), 74)
                for row in ordered:
                    payload = bytes.fromhex(row["payload_hex"])
                    self.assertEqual(len(payload), 52 + settings["useful_bytes"])
                    self.assertEqual(hashlib.sha256(payload).hexdigest(), row["request_id"])

    def test_request_binding_across_runs_and_origins(self):
        fields = [("ab" * 32, 0, 0, 1), ("ab" * 32, 1, 0, 1), ("ab" * 32, 0, 1, 1),
                  ("bc" * 32, 0, 0, 1), ("ab" * 32, 0, 0, 2)]
        self.assertEqual(len({scheduled_request(*f, 0)["request_id"] for f in fields}), len(fields))

    def test_unsupported_or_missing_silent_leader_evidence_is_rejected(self):
        settings = self.settings("silent-first-leader")
        run_id = "ab" * 32
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            verified = {}
            for replica in settings["active"]:
                observer = root / f"observer-{replica}"
                observer.mkdir()
                data = json.dumps({"schema": "commit-moonshot-evidence-v1", "run_id": run_id, "observer": replica,
                                   "committed_blocks": [], "retained_timeout_certificates": []}).encode()
                (observer / "evidence.json").write_bytes(data)
                verified[str(replica)] = {
                    "evidence_sha256": hashlib.sha256(data).hexdigest(), "blocks": 0,
                    "proof_counts": dict.fromkeys(("explicit", "chained", "ancestor_of_explicit", "ancestor_of_chained"), 0),
                    "timeout_certificates": [],
                }
            with self.assertRaisesRegex(ValueError, "no verified timeout certificate"):
                check_native_proof_counts(root, run_id, settings, verified)
            verified["1"]["timeout_certificates"] = [{"view": 1, "signers": [1, 2, 3], "highest_locked_view": 0}]
            with self.assertRaisesRegex(ValueError, "timeout summaries disagree"):
                check_native_proof_counts(root, run_id, settings, verified)

    def test_signed_tail_checked_while_metrics_stop_at_freeze(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run_id = "ab" * 32
            settings = controls(4, 2, 1000, 100, 3, 100, 32, "healthy")
            ingress = write_ingress(root, run_id, settings)
            arm = {"epoch_us": 100, "measurement_end_us": 1000100, "freeze_us": 1100100}
            rows = []
            for i, at in enumerate([arm["freeze_us"], arm["freeze_us"] + 100]):
                rid = json.loads(Path(ingress[i]["path"]).read_bytes())["request_id"]
                rows.append({"run_id": run_id, "ordinal": i, "view": i + 1, "block_id": str(i),
                             "request_ids": [rid], "observed_us": at})
            verified = {}
            def write_observer(i, events):
                path = root / f"observer-{i}" / "output.jsonl"
                path.parent.mkdir(exist_ok=True)
                content = b"".join(json.dumps(event).encode() + b"\n" for event in events)
                path.write_bytes(content)
                verified[str(i)] = {"blocks": 2, "unique_requests": 2,
                                    "output_sha256": hashlib.sha256(content).hexdigest()}
            for replica in range(4):
                write_observer(replica, rows)
            result = reduce_verified_ledgers(root, run_id, settings, arm, ingress, verified)
            self.assertEqual(result["origin_local_delivered"], 1)
            self.assertEqual(result["missing_at_origins_by_freeze"], 1)
            self.assertEqual(result["window_origin_local_delivered"], 0)
            for observer in result["observers"].values():
                self.assertEqual((observer["ordered_blocks"], observer["signed_ordered_blocks"],
                                  observer["late_ordered_blocks"], observer["first_seen_requests"],
                                  observer["late_first_seen_requests"]), (1, 2, 1, 1, 1))

            write_observer(3, [rows[0], dict(rows[1], block_id="different")])
            with self.assertRaisesRegex(ValueError, "disagrees on ordered block"):
                reduce_verified_ledgers(root, run_id, settings, arm, ingress, verified, sqlite_path=root / "fork.sqlite")
            write_observer(3, [rows[0], dict(rows[1], observed_us=arm["epoch_us"])])
            with self.assertRaisesRegex(ValueError, "materialization clock"):
                reduce_verified_ledgers(root, run_id, settings, arm, ingress, verified, sqlite_path=root / "clock.sqlite")

    def test_reject_archive_without_expected_replica_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "unexpected observer cohort"):
                reduce_verified_ledgers(Path(temp), "ab" * 32, self.settings("healthy"), {}, [], {})
            self.assertFalse((Path(temp) / "qualified-output.sqlite").exists())


if __name__ == "__main__":
    unittest.main()

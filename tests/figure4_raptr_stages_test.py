from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import figure4_raptr_stages as reducer
from figure4_raptr_stages import native


class RaptrStages(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = root = Path(temp.name)
        config = dict(deployment_profile="loopback-figure4-n20-v1", addresses=reducer.MEMBERS,
                      run_id="11"*32, measurement_duration_ms=2000, latency_trace={"max_events": 30})
        native.atomic_json(root / "config.json", config)
        native.atomic_json(root / "archive-index.json", {})
        digest = native.sha256(root / "config.json")
        auth = dict(verified=True, verified_signers=reducer.MEMBERS, replicas=[],
                    verification_scope="signed-receipts-and-file-digests-only",
                    index_sha256=native.sha256(root / "archive-index.json"))
        epoch = 300
        for i in reducer.MEMBERS:
            node = root / f"replicas/node-{i}"
            node.mkdir(parents=True)
            at = epoch + 100_000*i
            key = dict(epoch=1, author="22"*32, nonce=i, id=2, digest="33"*32)
            block = dict(round=i, digest="44"*32)
            section = dict(kind="proofs")
            events = [
                dict(event="batch_stored", at_us=at+10, batch=key),
                dict(event="proposal_payload_selected", at_us=at+15, round=i, batches=[key], proof_count=1),
                dict(event="proposal_emitted", at_us=at+20, **block),
                dict(event="proposal_validated", at_us=at+30, **block),
                dict(event="committed", at_us=at+50, from_prefix=0, to_prefix=0, include_proofs=True, **block),
                dict(event="payload_ready", at_us=at+60, section=section, **block),
                dict(event="prefix_released", at_us=at+70, section=section, **block)]
            if i == 0:
                events.pop(0)  # completed but missing a stage
            if i == 8:  # a different leader selects node 9's batch before its execution in round 9
                events[1].update(at_us=at+100_012, batches=[dict(key, nonce=9)])
                events[2].update(at_us=at+100_013)
            trace = dict(schema="raptr-latency-trace-v1", replica=i, configuration_sha256=digest,
                         run_id=config["run_id"], clock="CLOCK_MONOTONIC", dropped=0, max_events=30,
                         events=events)
            tx = dict(origin=i, request_id=f"{i:064x}", sequence=0, own_credit=True,
                      eligible=True, first_seen=True)
            append = at + (200_000 if i == 19 else 90)  # include a completion in the drain
            output = dict(event=0, block=block, section=section, batches=[dict(key=key, transactions=[tx])],
                          timing_contract=reducer.stages.ENDPOINT, app_processing_start_us=at+80,
                          append_us=append, journal_constructed_us=append+3)
            request = dict(request_id=tx["request_id"], sequence=0, planned_us=at, admitted_us=at,
                           first_materialized_us=None if i == 11 else append, first_materialized_event=0)
            files = []
            for name, obj in [("latency-trace.json", trace), ("effective-profile.json", {}),
                              ("planned.jsonl", {}), ("workload-manifest.json", {}),
                              ("output.jsonl", output), ("requests.jsonl", request)]:
                native.atomic_json(node / name, obj)
                if name == "output.jsonl" and i == 11:
                    (node / name).write_bytes(b"")
                files.append(dict(name=name, **native.file_record(node / name)))
            body = dict(epoch_us=epoch, id=i, run_id=config["run_id"], configuration_sha256=digest,
                        status="completed", files=files)
            native.atomic_json(node / "final.json", dict(signer=i, body=body))
            auth["replicas"].append(dict(signer=i, receipt_sha256=native.sha256(node / "final.json")))
        self.summary = dict(status="passed", authentication=auth, configuration_sha256=digest,
                            epoch_us=epoch, fault_at_s=1, duration_s=2, loss=False)
        native.atomic_json(root / "summary.json", self.summary)

    def test_admission_windows_coverage_and_leader_interval(self):
        report = reducer.analyze(self.root)
        self.assertEqual(report["pre"]["exclusions"], {"missing_exact_batch_stored": 1})
        self.assertEqual(report["post"]["unmatched"], 1)
        self.assertEqual(report["pre"]["admitted"], 10)
        self.assertEqual(report["post"]["proposal_rounds"], 10)
        full = report["full"]
        self.assertEqual((full["covered"], full["invalid"], full["unmatched"]), (18, 1, 1))
        self.assertEqual(full["mean_proposal_interval_ms"], 100)
        self.assertAlmostEqual(full["mean_admission_to_append_ms"], (17*90 + 200_000) / 18_000)

    def test_fails_closed_on_missing_verification_and_changed_evidence(self):
        self.summary["authentication"]["verified"] = False
        native.atomic_json(self.root / "summary.json", self.summary)
        with self.assertRaisesRegex(ValueError, "verification"):
            reducer.analyze(self.root)
        self.summary["authentication"]["verified"] = True
        native.atomic_json(self.root / "summary.json", self.summary)
        (self.root / "replicas/node-0/latency-trace.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "evidence changed"):
            reducer.analyze(self.root)

    def test_exact_executing_membership_reproposal_and_separate_coverage(self):
        report = reducer.analyze(self.root)
        self.assertEqual(report["batches_by_proposal_count"], {1: 18, 2: 1})
        split = report["full"]["inclusion_split"]
        self.assertEqual(split["covered"], 17)
        self.assertEqual(split["exclusions"], {"missing_exact_execution_membership": 1})
        self.assertEqual(split["executed_on_later_proposal"], 1)
        self.assertAlmostEqual(split["mean_ms"]["first_to_executing_selection"], 3 / 17_000)
        self.assertAlmostEqual(sum(split["mean_ms"].values()), .020)
        # The original observer did not need a matrix, broadcast or local votes.
        self.assertEqual(split["executing_proposal_path"]["covered"], 17)
        self.assertIsNone(split["executing_proposal_path"]["link"])
        self.assertEqual(split["first_batch_path"]["exclusions"], {"missing_boundary": 17})
        self.assertEqual(split["origin_vote_path"]["covered"], 0)
        self.assertIsNone(split["origin_vote_path"]["p95_ms"]["cc_send_to_commit"])

    def test_directed_links_follow_first_selection_then_execution(self):
        # Round 8 selects node 9's batch optimistically, round 9 executes it
        # via a proof. Their leader queues and the two vote rounds differ.
        key = dict(epoch=1, author="22"*32, nonce=9, id=2, digest="33"*32)
        at = self.summary["epoch_us"] + 900_000
        first = [
            dict(event="proposal_pull_started", round=8, at_us=at+12, minimum_batch_age_us=30_000),
            dict(event="batch_received", batch=key, at_us=at+11),
            dict(event="batch_queued", batch=key, at_us=at+12, creation_wall_us=10**15,
                 observer_wall_us=10**15 + 29_999)]
        block = dict(round=9, digest="44"*32)
        origin = [
            dict(event="batch_broadcast", batch=key, at_us=at+10),
            dict(event="batch_received", batch=key, at_us=at+14),
            dict(event="qc_vote_sent", at_us=at+31, prefix=8, peer=9, round=8, digest="44"*32),
            dict(event="qc_vote_sent", at_us=at+32, prefix=8, peer=9, round=9, digest="55"*32),
            dict(event="qc_vote_sent", at_us=at+39, prefix=8, peer=9, **block),
            dict(event="qc_vote_sent", at_us=at+34, prefix=5, peer=9, **block),
            dict(event="cc_vote_sent", at_us=at+45, prefix=8, peer=9, **block)]
        self.summary["one_way_ms"] = [[0 if i == j else 1 for j in reducer.MEMBERS]
                                      for i in reducer.MEMBERS]
        self.summary["one_way_ms"][9][8] = .0005
        self.update_trace(8, first, optimistic=True)
        self.update_trace(9, origin)
        report = reducer.analyze(self.root)
        split = report["pre"]["inclusion_split"]
        batch = split["first_batch_path"]
        self.assertEqual(batch["covered"], 1)
        self.assertEqual(batch["mean_ms"], {"stored_to_broadcast": 0, "broadcast_to_leader_receipt": .001,
                                            "leader_receipt_to_queue": .001, "leader_queue_to_selection": 0})
        self.assertAlmostEqual(batch["link"]["mean_excess_ms"], .0005)
        self.assertEqual(batch["optimistic_age_at_queue"]["mean_ms"]["remaining_minimum_age"], .001)
        self.assertEqual(split["executing_proposal_path"]["link"]["mean_configured_ms"], 0)
        self.assertEqual(split["executing_selection_proofs"] - split["first_selection_proofs"], 1)
        votes = split["origin_vote_path"]
        self.assertEqual((votes["first_qc_partial"], votes["covered"]), (1, 1))
        self.assertEqual(votes["mean_ms"], {"validation_to_first_qc_send": .004,
                                            "first_qc_send_to_cc_send": .011, "cc_send_to_commit": .005})
        self.assertEqual(report["post"]["inclusion_split"]["origin_vote_path"]["covered"], 0)

    def update_trace(self, replica, extra, optimistic=False):
        node = self.root / f"replicas/node-{replica}"
        path = node / "latency-trace.json"
        trace = native.bounded_json(path)
        if optimistic:
            trace["events"][1]["proof_count"] = 0
        trace["events"].extend(extra)
        native.atomic_json(path, trace)
        receipt = native.bounded_json(node / "final.json")
        receipt["body"]["files"][0].update(native.file_record(path))
        native.atomic_json(node / "final.json", receipt)
        auth = self.summary["authentication"]
        auth["replicas"][replica]["receipt_sha256"] = native.sha256(node / "final.json")
        native.atomic_json(self.root / "summary.json", self.summary)

    def test_out_of_order_votes_and_inverted_wall_age_do_not_shift_other_stages(self):
        key = dict(epoch=1, author="22"*32, nonce=4, id=2, digest="33"*32)
        at = self.summary["epoch_us"] + 400_000
        block = dict(round=4, digest="44"*32)
        self.update_trace(4, [
            dict(event="proposal_pull_started", round=4, at_us=at+14, minimum_batch_age_us=30_000),
            dict(event="batch_broadcast", batch=key, at_us=at+11),
            dict(event="batch_received", batch=key, at_us=at+12),
            dict(event="batch_queued", batch=key, at_us=at+13, creation_wall_us=10**15,
                 observer_wall_us=10**15 - 1),
            dict(event="qc_vote_sent", at_us=at+40, prefix=8, peer=4, **block),
            dict(event="cc_vote_sent", at_us=at+39, prefix=8, peer=4, **block)], optimistic=True)
        split = reducer.analyze(self.root)["full"]["inclusion_split"]
        self.assertEqual(split["covered"], 17)
        self.assertEqual(split["origin_vote_path"]["exclusions"],
                         {"nonsequential_boundaries": 1, "missing_boundary": 16})
        batch = split["first_batch_path"]
        self.assertEqual(batch["covered"], 1)
        self.assertEqual(batch["optimistic_age_at_queue"]["exclusions"], {"inverted_wall_clock": 1})
        self.update_trace(4, [dict(event="batch_received", batch=key, at_us=at+9)])
        split = reducer.analyze(self.root)["full"]["inclusion_split"]
        self.assertEqual(split["first_batch_path"]["exclusions"]["nonsequential_boundaries"], 1)

    def test_weighted_coverage_and_nearest_ranks(self):
        path = reducer.Intervals("latency")
        path.observe(18, 2, 1002)
        path.observe(2, 3, 3003)
        path.observe(6, 7, 6)
        path.observe(5, 7, None)
        report = path.report()
        self.assertEqual((report["covered"], report["eligible"]), (20, 31))
        self.assertEqual(report["mean_ms"]["latency"], 1.2)
        self.assertEqual(report["p50_ms"]["latency"], 1)
        self.assertEqual(report["p95_ms"]["latency"], 3)

    def test_adapter_profile_merges_histograms_and_rejects_missing_data(self):
        self.assertIsNone(reducer.adapter_profile([]))
        sample = dict(count=2, sum_ns=2500, max_ns=1600, log2_us=[1, 1] + [0]*30)
        profiles = [{"proposal": {"queue": sample}}] + [{} for _ in range(19)]
        queue = reducer.adapter_profile(profiles)["measurements"]["proposal"]["queue"]
        self.assertEqual((queue["samples"], queue["replicas"]), (2, 1))
        self.assertEqual(queue["median_replica_seconds"], 0)
        self.assertEqual(queue["mean_ms"], 0.00125)
        self.assertEqual(queue["p95_upper_ms"], 0.002)
        with self.assertRaisesRegex(ValueError, "partial adapter"):
            reducer.adapter_profile(profiles[:-1])
        sample["count"] += 1
        with self.assertRaisesRegex(ValueError, "invalid adapter"):
            reducer.adapter_profile(profiles)

    def test_rejects_invalid_matrix_and_misattributed_local_vote(self):
        for bad in ([], [[float("nan")] * 20 for _ in reducer.MEMBERS]):
            with self.assertRaisesRegex(ValueError, "delay matrix"):
                reducer.Leaders(bad)
        self.update_trace(1, [dict(event="qc_vote_sent", at_us=1, peer=7, prefix=8,
                                   round=1, digest="44"*32)])
        with self.assertRaisesRegex(ValueError, "local vote sender"):
            reducer.analyze(self.root)

    def test_rejects_truncated_trace_even_with_matching_digests(self):
        node = self.root / "replicas/node-0"
        path = node / "latency-trace.json"
        native.atomic_json(path, dict(native.bounded_json(path), dropped=1))
        receipt = native.bounded_json(node / "final.json")
        receipt["body"]["files"][0].update(native.file_record(path))
        native.atomic_json(node / "final.json", receipt)
        auth = self.summary["authentication"]
        auth["replicas"][0]["receipt_sha256"] = native.sha256(node / "final.json")
        native.atomic_json(self.root / "summary.json", self.summary)
        with self.assertRaisesRegex(ValueError, "incomplete or mismatched latency trace"):
            reducer.analyze(self.root)

    def test_rejects_wrong_origin_and_duplicate_credit(self):
        node = self.root / "replicas/node-0"
        with self.assertRaisesRegex(ValueError, "origin credit"):
            reducer.credits(node, 1)
        path = node / "output.jsonl"
        path.write_bytes(path.read_bytes()*2)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            reducer.credits(node, 0)


if __name__ == "__main__":
    unittest.main()

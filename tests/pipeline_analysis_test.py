"""Measurement-boundary regressions for the saved-run pipeline audit."""
import copy
import json
import tempfile
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import analyze_pipeline as audit
import delugi_trace as dt
import observation_quorum_timing as timing


class MeasurementBoundaries(unittest.TestCase):
    def test_cadence_ignores_unrelated_clock_offsets_and_requires_both_window_endpoints(self):
        rows = [dict(replica=0, round=1, proposal_us=1000000, in_measurement_window=True),
                dict(replica=0, round=5, proposal_us=1040000, in_measurement_window=True),
                dict(replica=1, round=2, proposal_us=5000000, in_measurement_window=True),
                dict(replica=1, round=6, proposal_us=5044000, in_measurement_window=True)]
        baseline = audit.normalized_cadence(rows)
        self.assertEqual([row["normalized_ms_per_round"] for row in baseline], [10, 11])
        shifted = copy.deepcopy(rows)
        for row in shifted:
            row["proposal_us"] += 900000000 if row["replica"] else 37000000
        self.assertEqual(audit.normalized_cadence(shifted), baseline)
        shifted[-1]["in_measurement_window"] = False
        self.assertEqual(len(audit.normalized_cadence(shifted)), 1)

    def test_final_cohort_is_not_the_window_completion_count(self):
        result = {"comparison": {"completion_count": 998}, "drain_complete": True,
                  "agreement": {"all_correct_overlap_prefixes_verified": True},
                  "cohort": {"scheduled": 1000, "completed": 1000, "unfinished": 0,
                             "all_correct_collection": {"completed": 1000}}}
        decomposition = {"covered": 1000, "excluded": {}}
        self.assertTrue(all(audit.completion_checks(result, decomposition).values()))
        result["comparison"]["completion_count"] = 1000
        result["cohort"].update(completed=999, unfinished=1)
        self.assertFalse(audit.completion_checks(result, decomposition)["intended_cohort_complete"])

    def test_a_different_direct_commit_digest_cannot_be_joined_to_the_proposal(self):
        events = [dict(event="ordering_outbox", round=1, at_us=10,
                       detail={"kind": "PROPOSE", "signer": 0}),
                  dict(event="proposal_validated", round=1, at_us=11, detail={"digest": [1] * 32}),
                  dict(event="direct_commit", round=1, at_us=30, detail={"digest": [2] * 32})]
        with self.assertRaisesRegex(ValueError, "different digests"):
            audit.leader_rows(0, {"events": events}, {"window_start_us": 0, "window_end_us": 100})

    def test_round_entry_precedes_local_construction_but_can_follow_remote_obs(self):
        def event(name, time, **detail):
            return {"event":name, "round":1, "at_us":time, "start_us":time, "detail":detail}

        signers = [0, 1, 2, 3]
        events = [event("handler", 4, kind="OBS", accepted=True, peer=1),
                  event("admission", 10),
                  event("observation_fixed", 11),
                  event("dissemination_outbox", 12, kind="OBS", signer=0, to=0),
                  event("handler", 15, kind="OBS", accepted=True, peer=2),
                  event("observation_quorum", 16, signers=[0, 1, 2]),
                  event("handler", 18, kind="OBS", accepted=True, peer=3),
                  event("input_membership", 21, pool=[{"signer":i} for i in signers]),
                  event("input_fixed", 22, signers=signers),
                  event("ordering_outbox", 23, kind="PROPOSE", signer=0)]
        trace = dict(schema=dt.CURRENT, events=events, replica=0, dropped=0)
        rows = audit.leader_rows(0, trace, dict(window_start_us=0, window_end_us=100))
        self.assertEqual((rows[0]["entry_to_quorum_ms"], rows[0]["quorum_to_input_ms"]), (.006,.006))
        self.assertEqual((rows[0]["first_quorum_signers"], rows[0]["proof_pool_signers"]),
                         ([0,1,2], signers))
        cfg = {"addresses": ["loopback"]*4}
        self.assertEqual(audit.guard_evidence(0,trace,cfg)["inputs_with_valid_final_proof_pool"], 1)
        with tempfile.TemporaryDirectory() as root:
            for i in range(4):
                doc = trace if not i else dict(schema=dt.CURRENT, replica=i, events=[], dropped=0)
                (Path(root)/f"replica-{i}.json").write_text(json.dumps(doc))
            rounds,_ = timing.round_timings(Path(root))
        self.assertEqual(rounds[1]["entry_to_first_remote_obs_signed"], -6)
        self.assertEqual(rounds[1]["first_quorum_to_fixed_input"], 6)
        events[8]["detail"]["signers"] = [0,1,2]
        with self.assertRaisesRegex(ValueError, "disagree"):
            audit.guard_evidence(0,trace,cfg)

    def test_duplicate_signers_and_unjustified_preparation_are_rejected(self):
        config = {"addresses": ["loopback"] * 4, "report_schedule": "pipeline"}
        progress = dict(event="progress_quorum", round=1, detail={"admit": 2, "signers": [0, 1, 1]})
        with self.assertRaisesRegex(ValueError, "duplicate"):
            audit.guard_evidence(0, {"events": [progress]}, config)
        report = dict(event="dissemination_outbox", round=9,
                      detail={"kind": "REPORT", "signer": 0, "admitted": 9, "schedule": "pipeline",
                              "local_report_horizon": 4, "closed_signers": [1], "exact_history_ready": False})
        with self.assertRaisesRegex(ValueError, "no justified"):
            audit.guard_evidence(0, {"events": [report]}, config)
        report["detail"]["closed_signers"] = [1, 2]
        counts = audit.guard_evidence(0, {"events": [report]}, config)
        self.assertEqual(counts["pipeline_reports_with_satisfied_guard"], 1)
        self.assertEqual(counts["report_branch_true_f_plus_one_closed"], 1)


if __name__ == "__main__":
    unittest.main()

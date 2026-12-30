"""Replay startup slots from synthetic native receipts, without remote access."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "benchmark")]
from bench.config import parameters
import delugi_trace
import delugi_origin
from robustness import wan, wan_silent as silent


def write(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(body, list):
        data = b"".join(json.dumps(row).encode() + b"\n" for row in body)
    else:
        data = json.dumps(body).encode()
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


class Opening(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.config = parameters(wan.profile("silence", paper_repository=ROOT.parent / "delugi-paper", nodes=4))
        self.arms = silent.plans(self.config, 4, 3100)
        self.live = [1, 2, 3]

    def test_fixed_arms(self):
        self.assertEqual([a["effective"]["faulty_identities"] for a in self.arms], [[], [0], [], [0], [], [1]])
        for key, value in (("history_lag", 4), ("ordering_mode", "canonical")):
            arm = self.arms[1]
            with self.assertRaises(ValueError):
                silent._arm(dict(arm, effective={**arm["effective"], key: value}))
        with self.assertRaises(ValueError):
            silent.plans(self.config, 4, 3200)
        self.config["protocol_options"]["simpleit-mempool"]["round_timeout_multiplier"] = 1
        with self.assertRaises(ValueError):
            silent.plans(self.config, 4, 3100)

    def delugi(self, healthy=False):
        active, fault = (list(range(4)), None) if healthy else (self.live, 0)
        reports = []
        for i in active:
            start = 1_000_000 * (i + 1)
            marks = []

            def event(label, r, offset, **detail):
                marks.append(dict(event=label, round=r, at_us=start + offset, detail=detail))

            event("run_context", 0, -20, instance=[0]*32, bound_ms=2000, ordering_mode="recovery", silent=fault)
            for r in (1, 2, 3):
                event("admission", r, 10 * (r - 1))
                if i == r - 1:
                    event("ordering_outbox", r, 10*r, kind="PROPOSE", signer=i, digest=[r]*32)
            for r in range(1 if healthy else 2, 4):
                event("direct_commit", r, 30 + r, digest=[r]*32)
            if not healthy:
                event("no_cer", 1, 50)
                event("no_vote_skip", 1, 60)
            for r in range(1 if healthy else 2, 4):
                event("prefix_release", r, 60 + r, digest=[r]*32)
            event("admission", 5, 70)
            trace = dict(schema=delugi_trace.CURRENT, events=marks, replica=i, dropped=0,
                         total=len(marks), detail_stride=64)
            controller = Mock(config=dict(addresses=list(range(4))), commands=[], traffic={i: {}})
            page = dict(replica=i, total=0, next_offset=None, entries=[], manifest=dict(body=dict(instance=[0]*32)))
            controller.request.return_value = dict(reply=dict(data=page))
            with patch.object(delugi_origin.detail, "trace_stream", return_value=trace):
                reports.append(delugi_origin.guest(controller, i, [0]*32, start+100, start+200, opening=True))
        return dict(status="passed", protocol_bound_ms=2000, ordering_options=dict(ordering_mode="recovery"),
                    stage_run_id="00"*32, origin_stages=reports, agreement=dict(executed_counts={0: 0}),
                    fault=dict(kind="none" if healthy else "native_protocol_silence_from_first_round",
                               replica=fault, correct_origins=active, honest_last_delivered=dict.fromkeys(active, 10)))

    def test_delugi_is_local_and_censors_next_rotation(self):
        healthy = silent.analyze(self.arms[0], self.delugi(True), self.root)
        self.assertEqual(healthy["slots"][0]["ordered_observations"], 4)
        trial = self.delugi()
        data = silent.analyze(self.arms[1], trial, self.root)
        self.assertEqual(data, silent.analyze(self.arms[1], json.loads(json.dumps(trial)), self.root))
        first, second, third = data["slots"]
        self.assertEqual([first["ordered_observations"], second["max_local_commit_us"],
                          third["max_local_ordered_us"]], [0, 32, 63])
        self.assertEqual(first["observers"][0]["strict_skip_us"], 60)
        self.assertEqual(second["observers"][0]["commit_to_ordered_us"], 30)
        self.assertTrue(second["observers"][0]["pre_load_commit"])
        trial["origin_stages"][0]["opening_ordering"]["next_rotation_at_us"] = 2_000_061
        second = silent.analyze(self.arms[1], trial, self.root)["slots"][1]
        self.assertIsNone(second["max_local_ordered_us"])
        self.assertTrue(second["observers"][0]["crossed_rotation"])

    def test_delugi_no_relabeling_or_cross_observer_disagreement(self):
        result = self.delugi()
        mark = result["origin_stages"][0]["opening_ordering"]["events"]
        mark.append(dict(event="direct_commit", at_us=2_000_005, round=1, digest="00"*32))
        with self.assertRaisesRegex(ValueError, "silent slot"):
            silent.analyze(self.arms[1], result, self.root)
        mark.pop()
        for event in mark:
            if event["round"] == 3 and "digest" in event:
                event["digest"] = "00"*32
        with self.assertRaisesRegex(ValueError, "disagree"):
            silent.analyze(self.arms[1], result, self.root)

    def moonshot(self):
        controls = dict(nodes=4, delta_ms=2000, view_timeout_multiplier=3, withheld_leader=0,
                        active=self.live, quorum=3, case=silent.CASES[1])
        reports, arms = {}, {}
        for i in self.live:
            start = i * 1_000_000
            arms[i] = dict(arm=dict(epoch_us=start, freeze_us=start+500, run_id="trial"))
            # Missing view 3 must not be filled by view 4 or another rotation.
            rows = [dict(ordinal=j, run_id="trial", view=v, block_id=str(v), observed_us=start + 80 + j)
                    for j, v in enumerate((2, 4, 6))]
            if i == 1:
                rows[0].update(proposal_us=start+40, commit_us=start+75)
            directory = self.root / f"observer-{i}"
            receipt = dict(output_sha256=write(directory / "output.jsonl", rows),
                           evidence_sha256=write(directory / "evidence.json", {}),
                           verified_proof_summaries=True,
                           timeout_certificates=[dict(view=1, signers=self.live)])
            reports[i] = dict(observer=receipt)
        return dict(status="completed", controls=controls, agreement=dict(verified_observers=self.live),
                    run_id="trial", correct_replicas=self.live, arms=arms, collection=reports,
                    view_one_timeout_observers=self.live, cleanup={0: dict(state="not_started", key_removed=True)})

    def test_moonshot_only_observed_views_and_same_host_clocks(self):
        result = self.moonshot()
        _, second, third = silent.analyze(self.arms[3], result, self.root)["slots"]
        self.assertEqual(second["max_local_ordered_us"], 80)
        self.assertEqual(second["observers"][0]["proposal_to_commit_us"], 35)
        self.assertIsNone(second["max_local_commit_us"])  # non-proposer timestamps absent
        self.assertEqual(third["ordered_observations"], 0)
        (self.root / "observer-1/output.jsonl").write_text("{}\n")
        with self.assertRaisesRegex(ValueError, "ledger"):
            silent.analyze(self.arms[3], result, self.root)

    def test_moonshot_needs_a_real_first_tc(self):
        result = self.moonshot()
        result["collection"][1]["observer"]["timeout_certificates"][0]["signers"] = [1, 1, 3]
        with self.assertRaisesRegex(ValueError, "signers"):
            silent.analyze(self.arms[3], result, self.root)

    def simpleit(self, *, with_timeout=True):
        keys = [bytes([i + 1])*32 for i in range(4)]
        names = [base64.b64encode(key).decode() for key in keys]
        live, nonce = [0, 2, 3], "ab"*16
        verify = silent._simple_verifier()
        c2 = dict(round=2, proposer=names[2], parent_cut=[0]*32, tips={})
        c3 = dict(round=3, proposer=names[3], parent_cut=list(verify["cut_digest"](c2)), tips={})
        anchor = list(verify["cut_digest"](c3))
        hosts = {1: dict(result=dict(status="completed", silent_leader=True, cohort_excluded=True,
                                     epoch_monotonic_ns=1_000_000))}
        write(self.root / "host-1/host-events.jsonl",
              [dict(event="leader_stopped_before_arm", replica=1, monotonic_ns=1000)])
        for i in live:
            start = (i + 1)*1_000_000
            events = [dict(event="committee", stakes=dict.fromkeys(names, 1), f=1, threshold=3)]
            if with_timeout:
                events.append(dict(event="timeout", certificate=dict(round=1, timeouts=[names[j] for j in live])))
            for j in live:
                events.append(dict(event="decide", crossed=j == 3,
                                   message=dict(author=names[j], origin=names[3], round=3, id=anchor)))
            events.append(dict(event="apply", round=3, anchor=anchor, cuts=[c2, c3],
                               accepted_us=[start+60, None], committed_us=start+90))
            files = {}

            def seal(name, data):
                files[name] = write(self.root / f"host-{i}" / name, data)
                return files[name]

            seal(f"fixture/workload-{i}.json", dict(id=i, members=[k.hex() for k in keys],
                                                    run_id=nonce*2, journal_limit_bytes=1_000_000))
            seal("fixture/remote-run.json", dict(correct=live, run_id=nonce*2, case=silent.CASES[1],
                timer_mapping=dict(Delta_ms=2000, round_timeout_multiplier=8, native_round_timeout_ms=16000)))
            digest = seal(f"fixture/observer-{i}/decisions.jsonl", events)
            body = dict(epoch_us=start, deadline_us=start+100, run_id=nonce*2,
                        decision_evidence=dict(file=dict(sha256=digest)))
            seal(f"fixture/observer-{i}/final.json", dict(body=body, body_hex=json.dumps(body).encode().hex()))
            hosts[i] = dict(result=dict(replica=i, status="completed", epoch_monotonic_ns=start*1000,
                                       native_verification=dict(id=i, verified=True), evidence_sha256=files))
        return dict(status="completed", ordering_rbc="opt-rbc", hosts=hosts, nonce=nonce,
                    native_output=dict(exact_native_prefix_agreement=True))

    def test_simpleit_indirect_path_and_timestamp_scope(self):
        result = self.simpleit()
        first, second, third = silent.analyze(self.arms[5], result, self.root)["slots"]
        self.assertEqual(first["leader"], 1)
        self.assertEqual(second["observers"][0]["decide_anchor"], 3)
        self.assertEqual(second["max_local_ordered_us"], 90)
        self.assertNotIn("proposal_us", second["observers"][0])
        self.assertNotIn("accepted_us", third["observers"][0])
        (self.root / "host-0/fixture/observer-0/decisions.jsonl").write_text("{}\n")
        with self.assertRaisesRegex(ValueError, "archive changed"):
            silent.analyze(self.arms[5], result, self.root)

    def test_simpleit_requires_timeout_prefix(self):
        with self.assertRaisesRegex(ValueError, "missing timeout"):
            silent.analyze(self.arms[5], self.simpleit(with_timeout=False), self.root)


if __name__ == "__main__":
    unittest.main()

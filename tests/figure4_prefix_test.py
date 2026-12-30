import io
from pathlib import Path
import sys
from unittest import TestCase, main
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import figure4_prefix as p


def batch(i):
    return dict(epoch=1, author=f"{i:064x}", nonce=4, id=i, digest=f"{i+10:064x}")


def vote(at, voter, prefix, kind="qc_vote_sent"):
    return at, voter, dict(event=kind, peer=voter, prefix=prefix)


def commit(at, observer, end, start=None):
    return at, observer, dict(event="committed", include_proofs=start is None,
                              from_prefix=start or 0, to_prefix=end)


class PublicationAudit(TestCase):
    def test_targets_include_all_remote_copies(self):
        header = "elapsed_us,sequence,peer,kind,bytes,omitted,key,txs,delay_us,target\n"
        key = batch(1)["digest"] + "+" + batch(2)["digest"]
        rows = [f"25,{i-1},{i},QS_BATCH,210,0,{key},2,{10 if i>5 else 0},1\n"
                for i in range(1, 20)]
        with patch.object(Path, "open", return_value=io.StringIO(header + "".join(rows))):
            target = p.targets(Path("fixture"), 0)
            self.assertEqual(target["digests"], key.split("+"))
            self.assertEqual(sum(t > 0 for t in target["delay_us"].values()), 14)
        with patch.object(Path, "open", return_value=io.StringIO(header + "".join(rows[1:]))):
            with self.assertRaises(ValueError):
                p.targets(Path("fixture"), 0)
        with patch.object(Path, "open", return_value=io.StringIO(header)):
            self.assertIsNone(p.targets(Path("fixture"), 0))

    def test_schedule_selects_leader_and_retains_escape_checks(self):
        digest = batch(0)["digest"]
        schedule = "publication-v2 20 50 0 0 1 1000\n"
        ledger = "elapsed_us,sequence,peer,kind,bytes,omitted,key,txs,delay_us,target\n" + "".join(
            f"25,{i-1},{i},QS_BATCH,210,0,{digest},2,{1000 if i > 1 else 0},1\n" for i in range(1, 20))
        releases = "elapsed_us,peer,key\n" + "".join(f"1025,{i},{digest}\n" for i in range(2, 20))
        with patch.object(p.figure4_loss, "verify", return_value={}):
            files = [io.StringIO(raw) for raw in (schedule, ledger, releases)]
            with patch.object(Path, "open", side_effect=files):
                leader, target = p.read_trial(Path("fixture"), {}, None)
                self.assertEqual(leader, 1)
                self.assertEqual(len(target["transport_accepted_us"]), 18)
            with patch.object(Path, "open", return_value=io.StringIO(schedule)):
                with self.assertRaisesRegex(ValueError, "requested leader"):
                    p.read_trial(Path("fixture"), {}, 2)
            files = [io.StringIO(raw) for raw in (schedule, ledger, releases.splitlines()[0])]
            with patch.object(Path, "open", side_effect=files):
                with self.assertRaisesRegex(ValueError, "incomplete delayed"):
                    p.read_trial(Path("fixture"), {}, None)

    def test_local_support_is_not_global_support(self):
        events = [vote(1, i, 8) for i in range(9)]
        events.extend((2, 0, dict(event="qc_vote_received", peer=i, prefix=8 if i < 4 else 1))
                      for i in range(14))
        events += [(3, 0, dict(event="qc_vote_received", peer=4, prefix=8)),
                   (4, 0, dict(event="qc_vote_received", peer=4, prefix=1)),
                   vote(5, 0, 1, "cc_vote_sent"),
                   (6, 0, dict(event="qc_vote_received", peer=5, prefix=8))]
        report = p.prefix_evidence(events, 1)
        seen = report["local_qc_at_cc_vote"][0]
        self.assertEqual(report["supporters_by_first_cc_vote"], 9)
        self.assertEqual((seen["received_qc_voters"], seen["received_supporters"],
                          seen["observed_prefix"]), (14, 5, 1))
        self.assertEqual(seen["prefixes"][5], 1)

    def test_proof_and_optimistic_boundaries(self):
        selection = dict(batches=[batch(i) for i in range(11)], proof_count=1,
                         subblock_sizes=[2, 2, 1, 1, 1, 1, 1, 1])
        self.assertEqual(list(p.sections(selection).values()), [-1, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7])
        selection["subblock_sizes"] = [1] * 8
        with self.assertRaises(ValueError):
            p.sections(selection)

    def test_votes_count_distinct_prefix_supporters_up_to_cutoff(self):
        events = [vote(10, i, 4) for i in range(6)]
        events += [vote(11, 0, 8), vote(12, 6, 3), vote(20, 3, 3, "cc_vote_sent"),
                   vote(23, 6, 5), vote(25, 9, 8), commit(24, 7, 3), commit(30, 7, 8, 3)]
        report = p.prefix_evidence(events[::-1], 3)
        self.assertEqual(report["outcome"], "truncated_at_target_subblock")
        self.assertEqual(report["supporters_by_first_cc_vote"], 6)
        self.assertEqual(report["supporters_by_first_commit"], 7)
        self.assertTrue(report["same_block_extension_covers_target"])
        self.assertEqual(p.prefix_evidence(events, 4)["outcome"], "earlier_gap")
        self.assertEqual(p.prefix_evidence(events, 2)["outcome"], "covered_by_first_prefix")
        self.assertIsNone(p.prefix_evidence(events, -1)["supporters_by_first_commit"])
        self.assertEqual(p.prefix_evidence([], 1)["outcome"], "no_observed_commit")
        self.assertEqual(p.prefix_evidence([], -1)["outcome"], "proof_selected_without_observed_commit")
        with self.assertRaises(ValueError):
            p.prefix_evidence([vote(10, 0, 9)], 3)

    def test_digest_join_avoidance_extension_and_origin_only_credit(self):
        item, other = batch(0), batch(1)
        audit = p.Audit(dict(sender=0, digests=[item["digest"]], publication_us=2,
                             delay_us={6: 10, 7: 10}), epoch=100)

        def add(member, at, kind, **extra):
            audit.observe(member, dict(at_us=100 + at, event=kind, **extra))

        add(0, 2, "batch_broadcast", batch=item)
        add(1, 3, "batch_stored", batch=other)
        add(2, 4, "proposal_pull_started", round=2, excluded_authors=[0], minimum_batch_age_us=1)
        add(3, 6, "proposal_payload_selected", round=3, batches=[item, other], proof_count=0)
        add(3, 7, "proposal_emitted", round=3, digest="34"*32)
        add(6, 8, "qc_vote_sent", round=3, digest="34"*32, peer=6, prefix=1)
        add(7, 12, "qc_vote_sent", round=3, digest="34"*32, peer=7, prefix=1)
        add(5, 9, "committed", round=3, digest="34"*32, include_proofs=True, from_prefix=0, to_prefix=0)
        add(4, 12, "proposal_payload_selected", round=4, batches=[item], proof_count=1)
        add(4, 13, "proposal_emitted", round=4, digest="45"*32)
        output = dict(block=dict(round=4, digest="45"*32), section=dict(kind="proofs"),
                      append_us=120, batches=[dict(key=other, transactions=[
                          dict(request_id="01"*32, origin=1, first_seen=True, eligible=True, own_credit=True),
                          dict(request_id="02"*32, own_credit=False)])])
        with patch.object(p, "journal", return_value=[output]):
            audit.output(Path("fixture"), 1, {p.batch_key(other)})
        key = p.batch_key(item)
        result = audit.item(key, audit.candidates()[key], 2)
        self.assertTrue(result["intended_first_pull"]["excluded"])
        self.assertFalse(result["intended_first_pull"]["carried"])
        self.assertTrue(result["later_proof_selection"])
        self.assertEqual(result["first_outcome"], "truncated_at_target_subblock")
        self.assertEqual(result["appearances"][0]["other_origin_stored_then_materialized"], 1)
        self.assertEqual(result["appearances"][0]["supporters_before_hold_deadline"], [6])
        add(0, 20, "batch_broadcast", batch=dict(item, nonce=10))
        with self.assertRaises(ValueError):
            audit.candidates()


if __name__ == "__main__":
    main()

"""Fast regression checks on the robustness reducers. No sockets required."""
import csv
import gzip
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from robustness.reduce import cohort, load_trial, reduce_trials
from robustness.mechanism import initial_view, proposals
from figure4_loss import prepare, verify


class Metrics(unittest.TestCase):
    def test_origin_filter_and_boundary(self):
        # An unaffected admission completes across the boundary. It contributes
        # to latency in the first window and to output in the second one.
        rows = [(0, 100, 600), (1, 300, 1000), (2, 1000, 1100), (3, None, None)]
        early, late = list(cohort(rows, 0, 0, 2000, 1000))
        self.assertEqual((early["admitted"], early["outputs"], early["p50_ms"]), (1,0,0.7))
        self.assertEqual((late["admitted"], late["outputs"], late["p50_ms"]), (1,2,0.1))

    def test_incomplete_coverage(self):
        rows = [(3, 0, None), (1, 0, 1200), (1, 0, None)]
        values, = list(cohort(rows, None, 0, 2000, 2000))
        self.assertEqual(values["unfinished"], 2)
        self.assertIsNone(values["p50_high_ms"])
        self.assertEqual(values["p50_low_ms"], 0)
        self.assertEqual(values["p50_ms"], 1.2)

    def trial(self, root, delay=800000):
        omission = root/"omission"
        prepare(omission, 1, 2, loss=False, publication=(1, delay))
        for src in range(20):
            with (omission/f"replica-{src}.csv").open("w") as stream:
                stream.write("elapsed_us,sequence,peer,kind,bytes,omitted,key,txs,delay_us,target\n")
                for i,peer in enumerate(j for j in range(20) if j != src):
                    hold = delay if src == 0 and peer != 1 else 0
                    stream.write(f"1000000,{i},{peer},BATCH,300,0,n{src},1,{hold},{int(src==0)}\n")
            with (omission/f"release-{src}.csv").open("w") as stream:
                stream.write("elapsed_us,peer,key\n")
                if src == 0 and delay:
                    for j in range(2,20):
                        stream.write(f"1800000,{j},n0\n")
        archive = root/"origins.csv.gz"
        with gzip.open(archive,"wt",newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(("origin","admitted_us","materialized_us"))
            for i in range(20):
                for j in range(3):
                    writer.writerow((i,j*1000000,j*1000000+400000))
        meta = dict(omissions=verify(omission),status="passed",publications=True,
                    loss=False,duration_s=3,fault_at_s=1,fault_end_s=2,rate=20,
                    encoded_transaction_bytes=310,useful_bytes=250,seed=91,
                    drain_s=1,sender=0,one_way_ms=[],delay_ms=delay//1000,target_leader=1,
                    origins_sha256=hashlib.sha256(archive.read_bytes()).hexdigest())
        (root/"summary.json").write_text(json.dumps(meta))

    def test_deferred_ledger_and_journal_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.trial(root)
            info,_ = load_trial(root)
            self.assertEqual((info["complete"],info["released"]), (60,18))
            with (root/"origins.csv.gz").open("ab") as stream:
                stream.write(b"x")
            with self.assertRaisesRegex(ValueError,"archive changed"):
                load_trial(root)

    def test_missing_release_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.trial(root)
            path = root/"omission/release-0.csv"
            path.write_text("\n".join(path.read_text().splitlines()[:-1])+"\n")
            with self.assertRaisesRegex(ValueError,"never accepted"):
                load_trial(root)

    def test_comparison_uses_hold_duration_and_same_19_origins(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            runs = [base/"control", base/"delay"]
            for folder, delay in zip(runs, [0,800000]):
                folder.mkdir()
                self.trial(folder,delay)
            reduce_trials(runs,base/"out",1,500)
            with (base/"out/phases.csv").open() as f:
                during = [r for r in csv.DictReader(f) if r["phase"] == "during"]
            self.assertEqual(len(during),2)
            for r in during:
                self.assertEqual((r["admitted"],r["start_s"],r["end_s"]), ("19","1.0","1.8"))
            with (base/"out/source.csv").open() as f:
                self.assertEqual(len(list(csv.DictReader(f))),6)

    def test_local_prefix_only_counts_votes_received(self):
        row = dict(prefixes={i:8 if i<5 else 1 for i in range(14)},received_supporters=5,
                   received_qc_voters=14, observed_prefix=1, voted_prefix=1)
        item = dict(local_qc_at_cc_vote=[row],subblock=1,supporters_by_first_cc_vote=9)
        self.assertEqual(initial_view(item,7),(14,5))
        row["received_supporters"] = 9
        with self.assertRaisesRegex(ValueError,"initial local vote view"):
            initial_view(item,7)

    def test_frontier_counts_only_sent_proposals_inside_hold(self):
        base = dict(round=1,leader=0,source_heights={"0":4,"1":5},source_target=4,
                    source_support=1,other_advanced=19,includes_height=False)
        items = [dict(base,proposal_us=t) for t in (None,100,150,200)]
        observed = list(proposals(dict(target="5-test",publication_us=100,hold_deadline_us=200,inputs=items)))
        self.assertEqual([r["during"] for r in observed],[1,1,0])


if __name__ == "__main__":
    unittest.main()

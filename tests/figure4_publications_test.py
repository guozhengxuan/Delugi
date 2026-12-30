import argparse
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import figure4_loss as loss
import figure4_proxy as proxy
import figure4_robustness as run


class PublicationTests(unittest.TestCase):
    def make(self, root, hold=0, omit=False):
        args = argparse.Namespace(publications=True, fault_at=5, fault_end=14, duration=30,
                                  delay_ms=hold, loss=omit, seed=91, target_leader=1)
        d = Path(loss.prepare_trial(root / "trial", args))
        for member in range(3):
            with (d / f"replica-{member}.csv").open("w") as f:
                print("elapsed_us,sequence,peer,kind,bytes,omitted,key,txs,delay_us,target", file=f)
                for seq in range(100):
                    peer = (member + 1 + seq%2) % 3
                    marked = int(member == 0 and seq < 2)
                    delay = 1000*hold if marked and peer != 1 else 0
                    bit = int(omit and member == 0 and seq == 10)
                    print(f"5001000,{seq},{peer},BATCH,510,{bit},h{seq//2},1,{delay},{marked}", file=f)
            with (d / f"release-{member}.csv").open("w") as f:
                print("elapsed_us,peer,key", file=f)
                if member == 0 and hold:
                    print(f"{5001001+1000*hold},2,h0", file=f)
        return d

    def test_v2_loss_and_control(self):
        for omit in (True, False):
            with TemporaryDirectory() as folder:
                d = self.make(Path(folder), omit=omit)
                report = loss.verify(d, 3)
                self.assertEqual((report["source"], report["during"], report["dropped"]),
                                 (100, 300, int(omit)))
                self.assertEqual(report["target_us"], 5001000)
                self.assertEqual(report["released"], 0)
                self.assertEqual(report["copy_tx_histogram"], {1: 300})

    def test_repair_data_duplicated_original_and_other_controls_rejected(self):
        with TemporaryDirectory() as folder:
            d = self.make(Path(folder), omit=True)
            path = d/"replica-0.csv"
            original = path.read_text()
            for old,new in [("BATCH","DATA"),("BATCH","PROPOSE"),(",1,h5,",",0,h5,"),
                            ("h10","h9"),("5001000","14000000")]:
                path.write_text(original.replace(old, new, 1))
                with self.assertRaises(ValueError):
                    loss.verify(d, 3)
            path.write_text(original)
            release = d/"release-1.csv"
            release.write_text(release.read_text()+"6000000,0,h0\\n")
            with self.assertRaises(ValueError):
                loss.verify(d, 3)

    def test_hold_released_once_after_deadline(self):
        with TemporaryDirectory() as folder:
            d = self.make(Path(folder), hold=8000)
            x = loss.verify(d,3)
            self.assertEqual((x["released"],x["max_release_lag_us"]), (1,1))
            path = d/"release-0.csv"
            header, row = path.read_text().splitlines()
            for body in ("", row+"\\n"+row, row.replace("13001001","13000999"),
                         row.replace("h0","h1"), row.replace(",2,",",1,")):
                path.write_text(header+"\\n"+body)
                with self.assertRaises(ValueError):
                    loss.verify(d,3)

    def test_refuse_combined_loss_and_delay(self):
        with TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                self.make(Path(folder), hold=8000, omit=True)

    def test_paired_arguments(self):
        args = argparse.Namespace(root_release=Path("/root-bin"),raptr_release=Path("/native-bin"),
                                  work=Path("/work"),rate=100,seed=91,workers=4,peer=4,hold_ms=8000)
        for trial in run.CASES:
            cmd = run.command(args, trial)
            if trial.startswith("A"):
                self.assertEqual([cmd[cmd.index(k)+1] for k in ("--duration","--fault-at","--fault-end")],
                                 ["180","60","120"])
            else:
                self.assertIn("--trace",cmd)
            self.assertEqual("--loss" in cmd, trial.endswith("loss"))
            self.assertEqual("--delay-ms" in cmd, trial.endswith("delay"))
            self.assertIn("--publications",cmd)
            self.assertNotIn("--online",cmd)

    def test_shared_sender_clock_preserves_serialization(self):
        import multiprocessing as mp
        c = proxy.Clock(mp.get_context("spawn"), 100)
        reference = proxy.delay.EgressLink(100)
        for now, count in [(0.1, 300),(0.1, 1000),(.2,8096),(.3,120)]:
            self.assertEqual(c.schedule(now, count),reference.schedule(now,count))
            self.assertEqual(c.bytes,reference.bytes)


if __name__=="__main__":
    unittest.main()

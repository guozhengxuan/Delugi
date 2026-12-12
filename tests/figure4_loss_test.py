import csv
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from figure4_loss import prepare, verify


class LossTest(unittest.TestCase):
    def test_replay_and_audit(self):
        with TemporaryDirectory() as parent:
            for enabled in (True, False):
                folder = Path(prepare(Path(parent) / str(enabled), 60, 100, loss=enabled))
                head, choices = (folder / "schedule.txt").read_text().splitlines()
                self.assertEqual(head, f"figure4-v1 60000000 100000000 0 {int(enabled)}")
                self.assertEqual(choices.split()[:5], ["10", "75", "22", "87", "86"])
                for i in range(3):
                    path = folder / f"replica-{i}.csv"
                    with path.open("w", newline="") as f:
                        writer = csv.writer(f)
                        writer.writerow(["elapsed_us", "sequence", "peer", "kind", "bytes", "omitted"])
                        for j in range(223):
                            writer.writerow([60_000_000 + j, j, (i + 1 + j % 2) % 3,
                                             "block", 5, int(enabled and i == 0 and j in (10, 175, 222))])
                report = verify(folder, members=3)
                self.assertEqual(report["dropped"], 3 if enabled else 0)
                self.assertEqual(report["during"], 669)
                self.assertEqual(report["source"], 223)
                with path.open("a") as f:
                    f.write("100000000,223,1,block,5,0\n")
                with self.assertRaises(ValueError):
                    verify(folder, members=3)
                with self.assertRaises(FileExistsError):
                    prepare(folder, 60, 100)

    def test_bounds(self):
        for start, end in ((-1, 100), (100, 100), (101, 100)):
            with self.assertRaises(ValueError):
                prepare("unused", start, end)


if __name__ == "__main__":
    unittest.main()

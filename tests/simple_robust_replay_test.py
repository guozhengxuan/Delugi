"""Exercise the signed-source pin and replay the native signature-free cut path."""
import csv
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/robustness"))
import simple_replay as replay


class NativeCutReplayTest(unittest.TestCase):
    def test_projection_and_source_pin(self):
        replay.checked_inputs()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            replay.project(root)
            native = (root / "src/native.rs").read_text()
            for name in ("process_cut_vote", "process_cut_certificate", "process_cut_timer",
                         "process_timeout", "handle_timeout_accept_action", "try_commit_round",
                         "emit_commit_to_committer", "safe_cut_parent"):
                self.assertEqual(native.count("fn " + name + "("), 1)
        with self.assertRaises(ValueError):
            replay.separate("a b a c", "a", "c")

    def test_existing_output_protected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "events.csv").write_text("existing")
            with self.assertRaises(FileExistsError):
                replay.run(root)
            self.assertEqual((root / "events.csv").read_text(), "existing")

    @unittest.skipUnless(os.getenv("SIMPLE_REPLAY_REFERENCE"),
                         "set SIMPLE_REPLAY_REFERENCE to the generated run to reproduce offline")
    def test_reference_against_fresh_replay(self):
        ref = Path(os.environ["SIMPLE_REPLAY_REFERENCE"])
        with tempfile.TemporaryDirectory() as tmp:
            fresh = Path(tmp)
            replay.run(fresh)
            manifest = json.loads((fresh / "manifest.json").read_text())
            for name in ("summary.csv", "events.csv"):
                self.assertEqual(replay.sha(ref / name), manifest["outputs"][name])
                self.assertEqual((ref / name).read_bytes(), (fresh / name).read_bytes())
            with (fresh / "events.csv").open(newline="") as fp:
                events = list(csv.DictReader(fp))
            with (fresh / "summary.csv").open(newline="") as fp:
                summaries = list(csv.DictReader(fp))

        self.assertEqual(len(summaries), 40)
        by_case = {}
        for e in events:
            key = int(e["n"]), e["case"], int(e["Delta_ms"])
            seq = by_case.setdefault(key, {})
            event = int(e["observer"]), int(e["round"]), e["event"]
            self.assertNotIn(event, seq)
            seq[event] = int(e["absolute_ms"]) - int(e["origin_ms"]), e["proposal_digest"]
        self.assertEqual(len(by_case), 20)
        for row in summaries:
            n, case, bound = int(row["n"]), row["case"], int(row["Delta_ms"])
            quiet = case == "silent"
            at = by_case[n, case, bound]
            j, hop = int(row["j"]), int(row["hop_ms"])
            r = j + int(row["successor"])
            live = set(range(n)) - ({j % n} if quiet else set())
            self.assertEqual({id for id, _, _ in at}, live)
            proposal_time, digest = at[r % n, r, "propose"]
            self.assertTrue(digest)
            self.assertEqual(proposal_time, int(row["propose_ms"]))
            self.assertEqual(bool((j % n, j, "propose") in at), not quiet)
            for replica in live:
                self.assertEqual(at[replica, j, "entry"][0], 0)
                if quiet:
                    self.assertEqual(at[replica, j, "timeout"][0], 8 * bound)
                    self.assertEqual(at[replica, j, "timeout_accept"][0], 8 * bound + hop)
                    self.assertEqual(at[replica, j, "timeout_certificate"][0], 8 * bound + 2 * hop)
                    self.assertNotIn((replica, j, "release"), at)
                else:
                    self.assertNotIn((replica, j, "timeout"), at)
                self.assertEqual(at[replica, r, "certificate"], (proposal_time + 2 * hop, digest))
                for stage in ("commit", "release"):
                    self.assertEqual(at[replica, r, stage], (proposal_time + 3 * hop, digest))
                    self.assertEqual(int(row[stage + "_ms"]), at[replica, r, stage][0])
            self.assertEqual(proposal_time, (8 * bound if quiet else 0) + 2 * hop * (r - j))


if __name__ == "__main__":
    unittest.main()

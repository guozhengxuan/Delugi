import unittest
from dataclasses import replace

from cryptography.exceptions import InvalidSignature
from commit_moonshot_model import Committee, QC, Simulation


class MoonshotTest(unittest.TestCase):
    def test_healthy_cadence_and_explicit_commit(self):
        for n in (4, 16, 40):
            for beta, rho in ((10, 10), (20, 5)):
                with self.subTest(n=n, beta=beta, rho=rho):
                    result = Simulation(n, beta, rho, 100, "healthy", 8).run()
                    rows = result["blocks"]
                    self.assertEqual([r["first_send"] for r in rows], [v * beta for v in range(8)])
                    for r in rows:
                        self.assertEqual(r["all_honest_latency"], beta + 2 * rho)
                        self.assertEqual(set(r["commit_paths"]), {"explicit"})

    def test_split_parent_then_silent_neighbor(self):
        for case in ("split-then-silent", "split-revealed-then-silent"):
            result = Simulation(4, 10, 10, 100, case).run()
            x, y, child, replacement, *later = result["blocks"]
            self.assertEqual((x["prepare_signers"]["normal"], y["prepare_signers"]["normal"]),
                             ([1], [2, 3]))
            if case == "split-revealed-then-silent":
                self.assertEqual(x["honest_body_holders"], [1, 2, 3])
                self.assertEqual(y["honest_body_holders"], [1, 2, 3])
            self.assertEqual(child["first_send"], 10)
            self.assertEqual(child["parent"], x["id"])
            self.assertFalse(any(child["prepare_signers"].values()))
            self.assertEqual((child["honest_first_qc"], child["honest_commits"]), ([None] * 3,) * 2)
            self.assertEqual([t[1] for t in result["timeout_sends"]], [300] * 3)
            self.assertEqual([t[2] for t in result["tc_entries"]], [310] * 3)
            self.assertEqual(replacement["first_send"], 310)
            self.assertEqual(replacement["honest_commits"], [340] * 3)
            self.assertEqual(replacement["payload"], child["payload"])
            self.assertNotEqual(replacement["id"], child["id"])
            self.assertEqual([r["view"] for r in later], [3, 4, 6, 7, 8])
            self.assertEqual(result["committed_payloads"], [f"value-{v}" for v in (2, 3, 4, 6, 7, 8)])

    def test_silent_predecessor_still_allows_explicit_commit(self):
        result = Simulation(4, 10, 10, 100, "silent").run()
        by_view = {r["view"]: r for r in result["blocks"]}
        self.assertNotIn(5, by_view)
        self.assertEqual(by_view[4]["all_honest_latency"], 30)
        self.assertLess(max(by_view[4]["honest_commits"]), by_view[6]["first_send"])

    def test_qc_rejects_duplicate_mixed_and_forged_votes(self):
        c = Committee(4)
        votes = tuple(c.sign(i, "normal", 1, "X") for i in range(3))
        qc = QC("normal", 1, "X", votes)
        qc.verify(c)
        for bad in (votes[:2], (votes[0], votes[0], votes[2]),
                    (*votes[:2], c.sign(2, "optimistic", 1, "X")),
                    (*votes[:2], c.sign(2, "normal", 2, "X")),
                    (*votes[:2], c.sign(2, "normal", 1, "Y"))):
            with self.assertRaises(AssertionError):
                replace(qc, votes=bad).verify(c)
        with self.assertRaises(InvalidSignature):
            replace(qc, votes=(*votes[:2], replace(votes[2], sender=3))).verify(c)


if __name__ == "__main__":
    unittest.main()

"""Positive and negative controls for the healthy, fork-free archive reduction."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from proposal_ready_replay import available_target


class FrozenPoolTests(unittest.TestCase):
    def test_supported_target_changes_only_after_complete_second_source_arrives(self):
        sources = [3, 6, 9]
        # Two source endpoints attest height 5, but only one is fully available
        # until the leader receives the source ending at height 9.
        self.assertEqual(available_target(2, sources, 5), 2)
        self.assertEqual(available_target(2, sources, 6), 3)
        self.assertEqual(available_target(2, sources, 8), 3)
        self.assertEqual(available_target(2, sources, 9), 6)

    def test_duplicate_endpoint_heights_count_separate_signers(self):
        self.assertEqual(available_target(3, [7, 7, 3], 7), 7)

    def test_two_observed_tips_can_advance_from_genesis_before_payload_arrives(self):
        self.assertEqual(available_target(0, [0, 7, 7], 0), 0)  # Archived constructor.
        self.assertEqual(available_target(0, [0, 7, 7], 0, observed_candidates=True), 7)
        self.assertEqual(available_target(0, [0, 6, 7], 0, observed_candidates=True), 0)
        self.assertEqual(available_target(3, [3, 7, 7], 3, observed_candidates=True), 3)

    def test_metadata_only_base_remains_available_without_old_payloads(self):
        self.assertEqual(available_target(9, [9, 10, 10], 6), 9)


if __name__ == '__main__':
    unittest.main()

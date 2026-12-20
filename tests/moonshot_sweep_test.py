"""Offline tests of recorded Moonshot proposal limits for live and saved sweeps."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import moonshot_budget
import sweep_results as sweep


class MoonshotSweepTests(unittest.TestCase):
    row = {'protocol': 'commit-moonshot'}

    def local(self, controls):
        manifest = {'status': 'verified', 'controls': controls,
                    'reduction': {'cohort': {'scheduled': 1}}}
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'manifest.json').write_text(json.dumps(manifest))
            return sweep.local_result(self.row['protocol'], directory)

    def test_local_and_remote_limits_match_effective_and_requested_options(self):
        for options, expected in (
                ({}, {'max_block_bytes': moonshot_budget.DEFAULT_BLOCK_BYTES}),
                ({'max_block_bytes': 170}, {'max_block_bytes': 170}),
                ({'max_block_txs': 2}, {'max_block_txs': 2})):
            with self.subTest(options=options):
                budget, _ = moonshot_budget.resolve(4, 25, options, moonshot_budget.DEFAULT_WIRE_BYTES, {})
                controls = dict(expected, transport={}, useful_bytes=25, private='excluded')
                local = self.local(controls)
                self.assertEqual(local['controls'], expected)
                for result in (local, {'controls': controls}):
                    sweep.check_controls(result, self.row, {'proposal_budget': budget})
                    sweep.check_controls(result, self.row, options)

    def test_equal_capacity_does_not_allow_a_different_limit_or_unit(self):
        # 170 and 171 serialized bytes both fit two 85-byte entries.
        budget, _ = moonshot_budget.resolve(4, 25, {'max_block_bytes': 170},
                                            moonshot_budget.DEFAULT_WIRE_BYTES, {})
        for options in ({'proposal_budget': budget}, {'max_block_bytes': 170}):
            for controls in (None, {}, {'max_block_bytes': 171}, {'max_block_txs': 2},
                             {'max_block_bytes': 170, 'max_block_txs': 2}, {'max_block_bytes': 170.0}):
                with self.subTest(options=options, controls=controls), self.assertRaisesRegex(ValueError, 'Moonshot'):
                    sweep.check_controls({'controls': controls}, self.row, options)
        with self.assertRaisesRegex(ValueError, 'Moonshot'):
            sweep.check_controls({'controls': {'max_block_txs': True}}, self.row, {'max_block_txs': 1})

    def test_only_archived_local_count_summaries_can_omit_controls(self):
        historical = {'local_manifest_sha256': 'a' * 64, 'runner_status': 'verified'}
        sweep.check_controls(historical, self.row, {'max_block_txs': 128})
        for result, options in (
                (historical, {}),
                (historical, {'max_block_bytes': 128}),
                (historical, {'proposal_budget': {'max_transactions': 128}}),
                ({}, {'max_block_txs': 128}),
                (dict(historical, local_manifest_sha256=None), {'max_block_txs': 128}),
                (dict(historical, controls={}), {'max_block_txs': 128}),
                (dict(historical, controls={'max_block_txs': 64}), {'max_block_txs': 128})):
            with self.subTest(options=options, result=result), self.assertRaisesRegex(ValueError, 'Moonshot'):
                sweep.check_controls(result, self.row, options)


if __name__ == '__main__':
    unittest.main()

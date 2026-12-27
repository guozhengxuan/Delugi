"""Validate explicit Raptr queue controls without binding ports or running replicas."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from evaluation_parameters import raptr_options
from run_raptr_sustained import make_config


class RaptrMempoolPolicyTests(unittest.TestCase):
    def config(self, options=None, case='healthy'):
        return make_config(Path('trial'), case=case, node_options=options,
                           addresses=[f'127.0.0.1:{9000+i}' for i in range(4)])

    def test_unset_policy_preserves_native_default_and_old_inputs(self):
        self.assertNotIn('mempool_policy', self.config())
        self.assertNotIn('mempool_policy', self.config({'limits': {'ingress_capacity': 100}}))

    def test_network_controls_are_independent_booleans_and_opt_in(self):
        self.assertNotIn('network_pipeline', self.config())
        for split in (False, True):
            for parallel in (False, True):
                mode = dict(split_streams=split, parallel_verification=parallel)
                self.assertEqual(self.config({'network_pipeline':mode})['network_pipeline'], mode)
        for invalid in (None, 2, {'split_streams':1}, {'parallel_verification':'false'}, {'unknown':True}):
            with self.assertRaises(ValueError):
                self.config({'network_pipeline':invalid})

    def test_qs_verification_lane_cap_requires_separate_dispatch(self):
        mode = dict(parallel_verification=True, max_qs_verification_lanes=4)
        self.assertEqual(self.config({'network_pipeline': mode})['network_pipeline'], mode)
        for enabled, limit in ((False, 2), (True, 0), (True, 257), (True, True)):
            with self.assertRaises(ValueError):
                self.config({'network_pipeline': dict(parallel_verification=enabled,
                                                      max_qs_verification_lanes=limit)})

    def test_output_verification_controls_preserve_implicit_default_and_validate_types(self):
        self.assertNotIn('output_verification', self.config())
        for parallel in (False, True):
            policy = {'parallel': parallel, 'min_batch_txns': 64}
            self.assertEqual(self.config({'output_verification': policy})['output_verification'], policy)
            policy.update(verify_on_ingest=True, prioritize_publication=parallel, ingest_cache_transactions=262144)
            self.assertEqual(self.config({'output_verification': policy})['output_verification'], policy)
        for policy in (None, {'parallel': 1}, {'parallel': 'false'}, {'min_batch_txns': True},
                       {'prioritize_publication': 1}, {'prioritize_publication': 'true'},
                       {'ingest_cache_transactions': 0}, {'ingest_cache_transactions': 1_000_001},
                       {'min_batch_txns': 0}, {'min_batch_txns': 1_000_001}, {'workers': 12}):
            with self.assertRaises(ValueError):
                raptr_options({'output_verification': policy})

    def test_independent_scheduling_and_native_age_controls(self):
        self.assertNotIn('scheduling', self.config())
        for lifo in (False, True):
            for offload in (False, True):
                mode = {'disable_lifo_slot': lifo, 'offload_publication': offload}
                self.assertEqual(self.config({'scheduling': mode})['scheduling'], mode)
        for age in (0, 10_000, 30_000):
            qs = {'opt_qs_minimum_batch_age_usecs': age}
            cfg = self.config({'consensus': {'intra_consensus_channel_buffer_size': 10},
                               'quorum_store': qs})
            self.assertEqual(cfg['quorum_store'], qs)
            self.assertEqual(cfg['consensus']['intra_consensus_channel_buffer_size'], 10)
        for bad in ({'scheduling': {'offload_publication': 0}},
                    {'scheduling': {'disable_lifo_slot': 'true'}},
                    {'quorum_store': {'opt_qs_minimum_batch_age_usecs': -1}},
                    {'quorum_store': {'opt_qs_minimum_batch_age_usecs': False}},
                    {'consensus': {'intra_consensus_channel_buffer_size': 0}}):
            with self.assertRaises(ValueError):
                raptr_options(bad)

    def test_explicit_policy_with_existing_overrides(self):
        for policy in ('benchmark_fifo', 'retained'):
            options = {'mempool_policy': policy, 'limits': {'ingress_capacity': 100},
                       'quorum_store': {'batch_generation_poll_interval_ms': 10,
                                        'batch_generation_min_non_empty_interval_ms': 5}}
            for case in ('healthy', 'silent-first-leader', 'missing-payload-recovery'):
                with self.subTest(policy=policy, case=case):
                    result = self.config(options, case)
                    self.assertEqual(result['mempool_policy'], policy)
                    self.assertEqual(result['limits']['ingress_capacity'], 100)
                    self.assertEqual(result['quorum_store'], options['quorum_store'])
                    self.assertEqual(result['delta_ms'], 100)

    def test_policy_is_exact_and_does_not_enable_unknown_options(self):
        for value in (None, {}, True, 0, ['retained'], 'fifo', 'Retained'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.config({'mempool_policy': value})
        for other in ({'unknown': {}}, {'quorum_store': {'unknown': 1}},
                      {'limits': {'ingress_capacity': True}}):
            with self.assertRaises(ValueError):
                raptr_options(dict(other, mempool_policy='retained'))


if __name__ == '__main__':
    unittest.main()

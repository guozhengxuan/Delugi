"""Offline Mysticeti-C pilot scope and publisher settings, no cloud operations."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import remote_native


class Warmed(unittest.TestCase):
    pilot = dict(population_profile='compact-n10-n50-v1', case='healthy', rate=75_000,
                 useful_bytes=25, duration=45, warmup=0, discard_prefix_s=15,
                 drain=5, bound_ms=2_000)

    def test_global_rate_and_drain_gate(self):
        for rate in (75_000, 500_000):
            cfg = remote_native.native.settings(self.pilot | dict(rate=rate), 31, 'mysticeti')
            self.assertEqual(cfg['counts'], [(rate*45+30-i)//31 for i in range(31)])
            self.assertTrue(remote_native.compact_drain('mysticeti', cfg))
            root = Path('owned')
            ((_, _, env),) = remote_native.native.launches(
                'mysticeti', root, 0, {'mysticeti': 'node', 'replay': 'replay'}, cfg, sys.executable, 0)
            self.assertEqual(env['BENCHMARK_GLOBAL_RATE'], str(rate))
            self.assertEqual(env['BENCHMARK_WARMUP_US'], '0')
            self.assertEqual(env['BENCHMARK_DURATION_US'], '45000000')
            self.assertEqual(env['BENCHMARK_DRAIN_US'], '5000000')
            self.assertEqual(env['BENCHMARK_DRAIN_DIR'], str(root/'observer'))
            self.assertEqual(cfg['discard_prefix_s'], 15)
            self.assertEqual(env['BENCHMARK_COHORT_OBSERVER'], 'full')

    def test_native_population_bounds_and_bad_prefix(self):
        with self.assertRaisesRegex(ValueError, 'per origin'):
            remote_native.native.settings(self.pilot | dict(rate=500_000), 4, 'mysticeti')
        for change in (dict(rate=500_001), dict(discard_prefix_s=45), dict(discard_prefix_s=True),
                       dict(drain=6), dict(warmup=1), dict(faulty=[0]), dict(population_profile=None)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                remote_native.native.settings(self.pilot | change, 31, 'mysticeti')

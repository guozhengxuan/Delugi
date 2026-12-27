"""No network. Check the six missing cells through the same adapters used by Fab."""
from pathlib import Path
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'benchmark'), str(ROOT/'scripts')]
from bench.config import parameters, select_parameters
import campaign_adapters
import campaign_execute
import qualify_mysticeti_local as qualifier
import remote_native
import run_sweep


class Warmed(unittest.TestCase):
    missing = ROOT/'benchmark/parameters.n31-missing-six.example.json'
    grid = ROOT/'benchmark/parameters.n31-protocol-refinement.example.json'

    def test_native_counter_boundaries_exclude_warmup_and_drain(self):
        def sample(t, n):
            return [dict(request_ns=t, response_ns=t+1, written_bytes=n+i) for i in range(4)]
        points = dict(before_load=sample(10,10), before_measure=sample(20,40),
                      after_measure=sample(30,100), final=sample(40,110))
        metrics = qualifier.traffic_summary(points)
        self.assertEqual(metrics['measurement_written_bytes'], 240)
        self.assertEqual(metrics['load_including_warmup_bytes'], 360)
        self.assertEqual(metrics['through_final_sample_bytes'], 446)
        for bad in (sample(30,100)[:-1], sample(15,100), sample(30,39)):
            with self.assertRaises(ValueError):
                qualifier.traffic_summary(points | dict(after_measure=bad))

    def test_exact_missing_workload(self):
        plan = run_sweep.plan_for(json.loads(self.missing.read_bytes()))
        self.assertEqual(plan['trial_count'], 6)
        self.assertNotIn('refinement',plan['config'])
        expected = [('delugi',35000),('mysticeti-c',35000),('mysticeti-c',50000),
                    ('raptr',50000),('autobahn',50000),('delugi',50000)]
        self.assertEqual([(t['protocol'],t['total_honest_input_tps']) for t in plan['trials']], expected)
        for protocol, rate in expected:
            r = campaign_adapters.resolve(plan['config'], protocol, 31, rate)
            e = r['effective']
            self.assertEqual(sum(r['allocation']['counts']), rate*45)
            self.assertEqual(e['duration'], dict(warmup_s=15,measure_s=30,drain_s=5))
            self.assertEqual(e['remote_evidence'], 'replica-local-v1')
            if protocol == 'mysticeti-c':
                self.assertEqual(e['timing']['leader_timeout_ms'], 2000)
                self.assertTrue(e['native_block_fetch']['periodic_fetch_strategy_runs'])
                host = campaign_execute.native_settings(r)
                host.pop('network')
                cfg = remote_native.native.settings(host, 31, 'mysticeti')
                self.assertEqual((cfg['duration'],cfg['warmup'],cfg['discard_prefix_s']), (45,0,15))
                self.assertTrue(remote_native.compact_drain('mysticeti', cfg))
                self.assertEqual(cfg['counts'],r['allocation']['counts'])
                root = Path('owned')
                ((_,_,env),) = remote_native.native.launches(
                    'mysticeti', root, 0, {'mysticeti':'node','replay':'replay'}, cfg, sys.executable, 0)
                self.assertEqual(env['BENCHMARK_DURATION_US'],'45000000')
                self.assertEqual(env['BENCHMARK_WARMUP_US'],'0')
                self.assertEqual(env['BENCHMARK_DRAIN_DIR'], str(root/'observer'))

    def test_fab_scope_and_bounds(self):
        value = select_parameters(self.grid, refine_points='2', refine_scope='protocol')
        plan = run_sweep.plan_for(value)
        self.assertEqual((plan['trial_count'],plan['maximum_trial_count']), (24,36))
        self.assertEqual(plan['config']['refinement']['scope'], 'protocol')
        self.assertNotIn('refinement',select_parameters(self.grid,refine_points='0')['bench'])
        self.assertRaises(ValueError,select_parameters,self.grid,refine_scope='guess')
        self.assertRaises(ValueError,select_parameters,self.grid,refine_scope='protocol',refine_points='0')
        value['bench']['rate'] = [35000,500000]
        config = parameters(value)
        r = campaign_adapters.resolve(config,'mysticeti-c',31,500000)
        self.assertEqual(sum(r['allocation']['counts']),22_500_000)
        self.assertLessEqual(max(r['allocation']['counts']),5_000_000)
        with self.assertRaisesRegex(ValueError,'per origin'):
            campaign_adapters.resolve(config,'mysticeti-c',4,500000)
        value['bench']['rate'][-1] = 500001
        with self.assertRaises(ValueError):
            run_sweep.plan_for(value)

    def test_invalid_prefix_and_legacy_archive(self):
        config = parameters(json.loads(self.missing.read_bytes()))
        cfg = campaign_execute.native_settings(campaign_adapters.resolve(config,'mysticeti-c',31,35000))
        cfg.pop('network')
        for diff in [dict(discard_prefix_s=45),dict(discard_prefix_s=True),dict(drain=6),
                     dict(warmup=1),dict(faulty=[0]),dict(population_profile=None)]:
            with self.subTest(diff=diff), self.assertRaises(ValueError):
                remote_native.native.settings(cfg|diff,31,'mysticeti')
        with self.assertRaisesRegex(ValueError,'unified Linux publication'):
            campaign_execute.validate_artifacts(
                dict(protocols=['mysticeti-c'], duration={'warmup_s':1}),
                {'mysticeti-c':{'archive':'unverified'}})

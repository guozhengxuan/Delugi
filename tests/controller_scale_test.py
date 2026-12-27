"""Run locally. No hosts, credentials, native trial or cloud SDK required."""
from pathlib import Path
import hashlib
import json
import random
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'benchmark')]
import campaign_adapters
import campaign_execute as engine
from bench.config import parameters, select_parameters
from cohort_metrics import window_stability
from compact_campaign import create_plan
from evidence_progress import evidence_timeout_s, limits, population
from replica_evidence import pack, unpack
from stress_controller import PROTOCOLS, exercise


class ControllerScale(unittest.TestCase):
    def setUp(self):
        self.template = json.loads((ROOT/'benchmark/parameters.controller-six.example.json').read_bytes())
        # A fresh clone may have only the pinned sibling manuscript. The
        # regular manifest verification still checks every source hash.
        spec = self.template['specification']
        if not (ROOT/spec['paper_repository']).is_dir():
            spec['paper_repository'] = '../delugi-paper'

    def test_six_protocols_all_resolved_counts_and_measured_rows(self):
        params = select_parameters(self.template, nodes='31', rate='75000,100000,150000,200000,500000',
                                   tx_size='25', refine_points='0')
        plan = create_plan(parameters(params))
        arms = campaign_adapters.resolve_plan(plan)
        self.assertEqual(len(arms), 30)
        self.assertEqual({a['protocol'] for a in arms}, set(PROTOCOLS))
        engine.validate_resolved(arms)
        for arm in arms:
            rate = arm['effective']['total_honest_input_tps']
            self.assertEqual(population(arm), 45*rate)
            self.assertLessEqual(max(arm['allocation']['counts']),725807)
        for protocol in PROTOCOLS:
            check = exercise((protocol, 31, 500, 1, 2, 25))
            self.assertEqual(check['input_rows'], 1500)
            self.assertEqual(check['admitted_unfinished'], 2)
            self.assertEqual(check['rejected'], 1)
            self.assertGreater(check['excluded_carry_over'], 0)

    def test_fab_offline_and_monitored_overrides_have_the_same_digest(self):
        import fabfile
        from bench import monitored
        selectors = dict(params=self.template, nodes='31', protocols=','.join(PROTOCOLS),
                         rate='75000,500000', tx_size='25', warmup='13', duration='24',
                         refine_points='0')
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)/'preview.json'
            auth = Path(folder)/'fixture.json'
            auth.write_text(json.dumps(dict(budget_fen=12345,monitored_budget={})))
            with patch.object(fabfile,'show'), patch.object(fabfile,'Bench') as bench, \
                    patch.object(monitored,'supervise') as run, patch.object(monitored,'validate') as validate:
                bench.return_value.settings.root = Path(folder)/'unlaunched'
                bench.return_value.settings.provider = 'aliyun'
                validate.return_value = [dict(maximum_instances=31,region='simulation')]
                fabfile.plan.body(None, **selectors, workload_only=True, output=str(out))
                fabfile.monitored.body(None, **selectors, authorization=str(auth), check_only=True)
                selected = bench.call_args.args[1]
                plan = json.loads(out.read_text())['plan']
                self.assertEqual(plan, create_plan(parameters(selected)))
                self.assertEqual(plan['trial_count'],12)
                self.assertEqual(plan['config']['duration'], dict(warmup_s=13,measure_s=24,drain_s=5))
                run.assert_not_called()

    def test_limits_are_distinct_from_consensus_and_cover_every_origin(self):
        self.assertEqual(evidence_timeout_s(3_374_997), 900)
        self.assertEqual(evidence_timeout_s(22_500_000), 3300)
        self.assertGreater(limits(22_500_000)['rpc_s'], limits(22_500_000)['replay_s'])
        self.assertGreater(limits(22_500_000)['supervisor_tail_s'], limits(22_500_000)['rpc_s'])
        for key in ('allocation','finite_workload'):
            self.assertEqual(population({key:dict(counts=[3,4,5])}), 12)
        for bad in (-1, True, 3.5, None):
            with self.assertRaises(ValueError):
                population({'counts':[bad]})
            with self.assertRaises(ValueError):
                evidence_timeout_s(bad)

    def test_streaming_latency_decode_handles_chunk_boundaries_and_bad_frames(self):
        rng = random.Random(21)
        values = sorted(rng.randrange(60_000_000) for _ in range(130_001))
        text = pack(values)
        self.assertEqual(list(unpack(text,len(values),60_000_000)),values)
        for broken,n,maximum in ((text[:-4],len(values),60_000_000),(text+text,len(values),60_000_000),
                                 (text,len(values)-1,60_000_000),(text,len(values),1)):
            with self.assertRaises(ValueError):
                list(unpack(broken,n,maximum))
        self.assertEqual(list(unpack(pack([]),0,0)),[])

    def test_window_counts_match_direct_boundary_definition(self):
        rows = [(0, 1, 10, None), (4, None, None, 6), (10, 10, 20, None),
                (10, 13, None, None), (82, 83, 101, None), (82, 91, 100, None)]
        v = window_stability({i:dict(window_start_us=0,window_end_us=100) for i in (0,1)},
                             [0,1], lambda _: iter(rows))
        for j, sample in enumerate(v['samples']):
            at = 10*j
            pending = [r for r in rows if r[2] is None or r[2] >= at]
            self.assertEqual(sample['scheduled_not_output'], 2*sum(s < at for s,*_ in pending))
            self.assertEqual(sample['pending_admitted'], 2*sum(a is not None and a < at for _,a,*_ in pending))

    def test_diagnostic_sidecar_is_bound_for_failed_and_successful_rows(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root/'result.json'
            trace = dict(hosts=[{'ticks':[0,1,2]}]*31)
            data = dict(status='failed', tcp_window=trace)
            for status in ('failed','completed'):
                data['status'] = status
                engine._save_trial_result(path, data)
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                self.assertNotIn('tcp_window', json.loads(path.read_bytes()))
                self.assertEqual(engine.read_trial_result(path, digest), data)
            side = root/'tcp-window.json'
            side.write_text('{}')
            with self.assertRaises(ValueError):
                engine.read_trial_result(path, digest)
            with self.assertRaises(ValueError):
                engine._save_trial_result(path, data)
            side.unlink()
            side.symlink_to(path)
            with self.assertRaises(ValueError):
                engine.read_trial_result(path, digest)


if __name__ == '__main__':
    unittest.main()

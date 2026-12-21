"""Regression checks for local operation timings, using synthetic input only."""
import csv
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'benchmark'))
from bench import role_plot
from bench.logs import LogParser, ParseError
from role_summary import PROPOSER, VOTER, aggregate, delugi_spans, encode
from stage_summary_test import fixture


def instrument(root):
    fixture(root)
    plan = json.loads((root/'plan.json').read_bytes())
    plan['config']['duration']['drain_s'] = 1
    (root/'plan.json').write_text(json.dumps(plan))
    state = json.loads((root/'state.json').read_bytes())
    for row in state['rows']:
        path = root/'trials'/row['trial_id']/'result.json'
        trial = json.loads(path.read_bytes())
        for r in trial['origin_stages']:
            data = {VOTER: encode([1_000_000]*(1+r['replica']))}
            if r['protocol'] != 'commit-moonshot':
                data[PROPOSER] = encode([2000])
            if r['protocol'] == 'simpleit-mempool':
                data['proposal_verify_support'] = encode([1000])
                data['lane_advance_generate'] = encode([3000])
            if r['protocol'] == 'autobahn':
                r['role_timing_window_us'] = dict(observed=995000, deadline=1000000)
            r['role_timing'] = data
        raw = json.dumps(trial).encode()
        path.write_bytes(raw)
        row['result']['sha256'] = hashlib.sha256(raw).hexdigest()
    (root/'state.json').write_text(json.dumps(state))


class OperationTimings(unittest.TestCase):
    def test_lane_queue_and_service_times_are_separate_and_simpleit_only(self):
        row = dict(replica=0, role_timing={
            'lane_vote_queue': encode([1_000_000, 5_000_000]),
            'lane_vote_permit': encode([800_000, 4_000_000, 1_200_000]),
            'lane_vote_dispatch': encode([200_000, 1_000_000]),
            'lane_vote_verify': encode([3_000_000, 7_000_000]),
            'lane_vote_resume': encode([100_000]),
            'availability_verify_share': encode([2_000_000, 2_000_000]),
        })
        ops = aggregate('simpleit-mempool', [row])['operations']
        self.assertEqual(ops['lane_vote_queue']['mean_ms'], 3)
        self.assertEqual(ops['lane_vote_permit']['mean_ms'], 2)
        self.assertEqual(ops['lane_vote_dispatch']['mean_ms'], 0.6)
        self.assertEqual(ops['lane_vote_resume']['mean_ms'], 0.1)
        self.assertEqual(ops['lane_vote_resume']['count'], 1)
        self.assertEqual(ops['lane_vote_verify']['mean_ms'], 5)
        self.assertEqual(ops['availability_verify_share']['mean_ms'], 2)
        with self.assertRaises(ValueError):
            aggregate('autobahn', [row])
        # Historical journals cover only queue and verification. Never infer
        # a zero wait for a stage missing from the old observation.
        old = dict(replica=1, role_timing={k: row['role_timing'][k]
                                         for k in ('lane_vote_queue', 'lane_vote_verify')})
        pooled = aggregate('simpleit-mempool', [row, old])['operations']
        self.assertEqual(pooled['lane_vote_queue']['observers'], 2)
        self.assertEqual(pooled['lane_vote_dispatch']['observers'], 1)

    def test_weighted_pooled_distribution_and_wire_compatibility(self):
        self.assertEqual(role_plot.upper_label(2.621439), '2.63')
        self.assertEqual(encode([0, 7, 8, 15, 16, 17, 31, 32]),
                         [8, 126, 0, 32, 0, 1, 7, 1, 8, 1, 15, 1, 16, 2, 23, 1, 24, 1])
        a = dict(replica=0, role_timing={VOTER: encode([9000000])})
        b = dict(replica=1, role_timing={VOTER: encode([1000000]*19), PROPOSER: encode([0])})
        out = aggregate('raptr', [a, b, dict(replica=2, role_timing={})])
        v = out['operations'][VOTER]
        self.assertEqual((v['count'], v['observers'], v['mean_ms']), (20, 2, 1.4))
        self.assertEqual(v['p50_upper_ms'], v['p95_upper_ms'])
        self.assertTrue(1 <= v['p95_upper_ms'] < 1.125)
        self.assertEqual(v['p99_upper_ms'], 9)
        self.assertEqual(out['operations'][PROPOSER]['p99_upper_ms'], 0)
        self.assertEqual(out['per_replica']['0'][VOTER]['mean_ms'], 9)

    def test_fail_closed_and_read_historical_profiles(self):
        self.assertIsNone(aggregate('raptr', [dict(replica=0)]))
        valid = dict(replica=0, role_timing={VOTER: encode([1])})
        with self.assertRaisesRegex(ValueError, 'missing'):
            aggregate('raptr', [valid, dict(replica=1)])
        for x in [[], [0,0,0,0,0,0], [1,2,1,1,1,1], [1,1,1,1,1,True],
                  [2,33,16,17,16,2,16,1], [3,48,16,17,16,3], [1,0,0,0,2**64,1]]:
            with self.subTest(x=x), self.assertRaises(ValueError):
                aggregate('raptr', [dict(replica=0, role_timing={VOTER:x})])
        with self.assertRaises(ValueError):
            aggregate('commit-moonshot', [dict(replica=0, role_timing={PROPOSER:encode([0])})])
        with self.assertRaises(ValueError):
            aggregate('delugi', [dict(valid, role_sampling=dict(detail_width=2, detail_stride=1))])

    def test_delugi_operation_boundaries(self):
        def span(event, start, end, path=None):
            return dict(event=event, start_us=start, at_us=end, detail=dict(path=path))
        trace = dict(detail_stride=16, detail_width=8, events=[
            span(VOTER, 9, 11, 'ingest'), span(VOTER, 10, 14, 'ingest'),
            span(VOTER, 15, 18, 'assembled'), span('input_membership', 20, 26),
            span('input_construct', 20, 26)])
        data = aggregate('delugi', [dict(replica=0, **delugi_spans(trace, 10))])
        self.assertEqual(data['status'], 'sampled')
        self.assertEqual({k: v['total_ns'] for k, v in data['operations'].items()},
                         {VOTER:4000, 'proposal_verify_self':3000, PROPOSER:6000})
        for invalid in [span(VOTER, 20, 14, 'ingest'), span(VOTER, 20, 21, 'ambiguous')]:
            with self.assertRaises(ValueError):
                delugi_spans(dict(events=[invalid]), 10)

    def test_stale_primary_cannot_bias_a_group(self):
        r = dict(replica=0, role_timing={PROPOSER:encode([750])},
                 role_timing_window_us=dict(observed=950000, deadline=1000000))
        stale = dict(replica=1, role_timing_unavailable='stale_snapshot')
        for p in ['autobahn', 'autobahn-blips']:
            data = aggregate(p, [r, stale])
            self.assertEqual((data['status'], data['stale_replicas'], data['operations']),
                             ('stale_snapshot', [1], {}))
            self.assertEqual(data['per_replica']['0'][PROPOSER]['count'], 1)
            for obs in [899999, 1000001]:
                with self.assertRaises(ValueError):
                    aggregate(p, [dict(r, role_timing_window_us=dict(observed=obs, deadline=1000000))])
            with self.assertRaises(ValueError):
                aggregate(p, [dict(stale, role_timing={})])
        with self.assertRaises(ValueError):
            aggregate('raptr', [stale])

    def test_fabric_render_and_immutable_result(self):
        import fabfile
        with tempfile.TemporaryDirectory() as folder, patch.object(fabfile, 'show') as show:
            root = Path(folder)
            instrument(root)
            dest = root/'figures'
            fabfile.decompose.body(None, campaign=str(root), output=str(dest))
            self.assertTrue(show.call_args.args[0]['no_cloud_calls'])
            for ext in ('pdf', 'png'):
                self.assertGreater((dest/f'role-timing-01.{ext}').stat().st_size, 2000)
            with (dest/'role-timing.csv').open() as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(len(rows), 24)
            self.assertTrue(all(r['count']=='10' for r in rows if r['operation']==VOTER))
            missing = [r for r in rows if r['status']=='not_applicable']
            self.assertEqual(len(missing), 2)
            self.assertTrue(all(r['protocol']=='commit-moonshot' and not r['mean_ms'] for r in missing))
            self.assertEqual(role_plot.measurement(dict(protocol='raptr'), VOTER), ('unavailable', {}))
            trial = json.loads((dest/'decomposition.json').read_text())['trials'][0]
            self.assertEqual(trial['mean_ms'], 500)
            self.assertEqual(trial['role_timing']['operations'][VOTER]['mean_ms'], 1)
            path = root/'trials/raptr-4/result.json'
            data = json.loads(path.read_text())
            data['origin_stages'][0]['role_timing'][VOTER][0] += 1
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ParseError, 'changed'):
                LogParser(root)

    def test_regular_plot_task_includes_role_files(self):
        import fabfile
        with tempfile.TemporaryDirectory() as folder, patch.object(fabfile, 'show') as show, \
                patch.object(fabfile, 'Bench') as bench, patch.object(fabfile, 'select_parameters'):
            root = Path(folder)
            instrument(root)
            bench.return_value.run_directory.return_value = root
            fabfile.plot.body(None)
            files = show.call_args.args[0]['decomposition']['files']
            self.assertIn(str(root/'figures/role-timing-01.pdf'), files)
            self.assertIn(str(root/'figures/role-timing.csv'), files)


if __name__ == '__main__':
    unittest.main()

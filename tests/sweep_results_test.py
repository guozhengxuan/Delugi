"""Offline sweep evidence tests. No protocol, SSH or cloud process is started."""
from __future__ import annotations
import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'benchmark'))
from bench.logs import LogParser, ParseError
import campaign_execute
import campaign_plot
import compact_campaign
import load_refinement
import sweep_results as sweep


def cohort(rate=100, goodput=80, *, complete=True):
    planned = rate * 30
    done = planned if complete else goodput * 30
    admitted = planned if complete else (planned + done) // 2

    def latency(value, population):
        endpoint = {'population': population, 'completed': done}
        for q in sweep.QUANTILES:
            endpoint[q] = {'status': 'observed' if complete else 'censored',
                           'value_ms': value if complete else None,
                           'lower_bound_ms': value if complete else value + 1000}
        return endpoint

    return {'scheduled': planned, 'admitted': admitted, 'completed': done, 'unfinished': planned - done,
            'admission_to_output': latency(300, admitted), 'scheduled_to_output': latency(350, planned),
            'window': {'unique_completion_tps': goodput, 'completion_count': goodput * 30,
                       'admission_tps': admitted / 30, 'admission_count': admitted}}


def row(protocol='raptr', **options):
    return {'trial_id': 'a', 'protocol': protocol, 'nodes': 4, 'case': 'healthy', 'phase': 'coarse',
            'rate': 100, 'status': 'completed', 'repeat': 0, 'duration_s': 30, **options}


class SweepResults(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def local(self, protocol, manifest):
        (self.root / 'manifest.json').write_text(json.dumps(manifest))
        return sweep.local_result(protocol, self.root)

    def test_raptr_authentication_contract_cannot_be_mislabeled_or_pooled(self):
        from run_raptr_sustained import authentication_summary
        settings = {'transaction_authentication': 'consensus_only'}
        reduced = {'cohort': cohort()}
        reduced.update(authentication_summary(settings, reduced['cohort']))
        result = self.local('raptr', dict(status='completed', reduction=reduced))
        sweep.check_controls(result, row(), settings)
        with self.assertRaisesRegex(ValueError, 'authentication differs'):
            sweep.check_controls(result, row(), {})
        metrics = sweep.metrics(result, row())
        self.assertEqual(metrics['transaction_authentication'], 'consensus_only')
        self.assertEqual(sweep.profile_id(row(metrics=metrics)), 'raptr-consensus-only')
        self.assertEqual(sweep.profile_id(row()), 'raptr')
        with self.assertRaisesRegex(ValueError, 'saved profile'):
            sweep.grouped([row(profile_id='raptr', **settings)])
        result['reduction']['cohort']['endpoint_contract'] = 'incorrect'
        with self.assertRaisesRegex(ValueError, 'endpoint differs'):
            sweep.check_controls(result, row(), settings)

    def test_log_sampling_and_transfer_counters_do_not_change_measurements(self):
        sample = {'requested_hosts': 1, 'selected_replicas': [3]}
        for protocol in ('raptr', 'autobahn', 'commit-moonshot'):
            record = {'cohort': cohort(), 'traffic_ledger': {'measurement_written_bytes': 12345}}
            before = sweep.metrics(record, row(protocol))
            streams = {str(i): {'archive_bytes': i + 1} for i in range(4)}
            if protocol == 'autobahn':
                record['hosts'] = {i: {'evidence': s} for i, s in streams.items()}
            elif protocol == 'commit-moonshot':
                record['collection'] = {i: {'stream': s} for i, s in streams.items()}
            else:
                record['collection'] = streams
            if protocol != 'commit-moonshot':
                record['log_sampling'] = sample
            after = sweep.metrics(record, row(protocol))
            self.assertEqual(after.pop('evidence_archive_bytes'), 10)
            self.assertEqual(after.pop('log_sampling', None), record.get('log_sampling'))
            self.assertEqual(before, after)
            streams['0'].clear()
            self.assertNotIn('evidence_archive_bytes', sweep.metrics(record, row(protocol)))

    def test_all_eight_local_result_shapes_preserve_window_and_cohort(self):
        self.assertEqual(set(compact_campaign.ALL_PROTOCOLS), set(campaign_plot.PROFILES))
        ledger = {'measurement_written_bytes': 15_000_000, 'whole_run_written_bytes': 17_000_000}
        sampler = {'0': {'available': True, 'window_aligned': True,
                         'measurement': {'written_bytes': 15_000_000},
                         'through_shutdown': {'written_bytes': 17_000_000}}}
        for protocol in compact_campaign.ALL_PROTOCOLS:
            with self.subTest(protocol=protocol):
                manifest = {'status': 'completed', 'commands': ['private test path']}
                if protocol == 'delugi':
                    manifest['trial'] = {'cohort': cohort(), 'total_run_tcp_written_bytes': 17_000_000,
                                         'comparison': {'protocol': protocol, 'traffic_boundary': 'TCP writes',
                                                        'replica_tcp_written_bytes': 15_000_000}}
                elif protocol in ('raptr', 'commit-moonshot'):
                    manifest['reduction'] = {'cohort': cohort(), 'traffic': sampler}
                    if protocol == 'commit-moonshot':
                        manifest['status'] = 'verified'
                    else:
                        manifest['reduction']['populations'] = {'offered': 3000}
                elif protocol.startswith('simpleit-'):
                    manifest.update(run={'variant': protocol},
                                    reduction={'metrics': cohort(), 'traffic': ledger,
                                               'population': {'0': {'offered': 3000}}})
                else:
                    manifest.update(cohort=cohort(), traffic_ledger=ledger, comparison={'protocol': protocol})
                result = self.local(protocol, manifest)
                self.assertEqual(result['status'], 'completed')
                self.assertNotIn('private test path', json.dumps(result))
                m = sweep.metrics(result, row(protocol))
                self.assertEqual(m['traffic_mbps_per_replica'], 1)
                self.assertEqual((m['offered_tps'], m['admission_tps'], m['goodput_tps']), (100, 100, 80))
                self.assertEqual((m['measurement_completion_count'], m['completed']), (2400, 3000))
                self.assertEqual((m['admission_p50_ms'], m['end_to_end_p50_ms']), (300, 350))
                if protocol.startswith('simpleit-') or protocol == 'raptr':
                    self.assertEqual(m['actual_offered_tps'], 100)

    def test_legacy_moonshot_keeps_missing_timing_and_suppresses_finisher_only_latency(self):
        reduction = {'planned_requests': 3000, 'origin_local_delivered': 2000,
                     'window_origin_local_delivered': 1500, 'window_goodput_tps': 50,
                     'latency_us': dict.fromkeys(sweep.QUANTILES, 125_000)}
        manifest = {'status': 'verified', 'reduction': reduction}
        profile = 'commit-moonshot'
        m = sweep.metrics(self.local(profile, manifest), row(profile))
        self.assertEqual((m['goodput_tps'], m['unfinished']), (50, 1000))
        for field in ('admitted', 'admission_tps', 'end_to_end_p95_ms', 'traffic_mbps_per_replica'):
            self.assertIsNone(m[field])
        reduction['origin_local_delivered'] = 3000
        m = sweep.metrics(self.local(profile, manifest), row(profile))
        self.assertEqual(m['end_to_end_p50_ms'], 125)
        self.assertIsNone(m['admission_p50_ms'])

    def test_no_profile_switch_or_unbound_population(self):
        with self.assertRaisesRegex(ValueError, 'protocol'):
            self.local('simpleit-mempool', {'status': 'completed', 'run': {'variant': 'simpleit-dispersed'},
                                             'reduction': {'metrics': cohort()}})
        with self.assertRaisesRegex(ValueError, 'cohort'):
            self.local('autobahn', {'status': 'completed'})
        self.assertIsNone(sweep.metrics(self.local('autobahn', {'status': 'failed'}), row('autobahn')))
        with self.assertRaisesRegex(ValueError, 'populations'):
            sweep.metrics({'cohort': dict(cohort(), admitted=1)}, row())
        with self.assertRaisesRegex(ValueError, 'traffic'):
            sweep.metrics({'cohort': cohort(), 'traffic_ledger':
                          {'measurement_written_bytes': 42, 'whole_run_written_bytes': 22}}, row())

    def test_output_gaps_use_same_origin_edges_and_verified_half_open_window(self):
        path = self.root / 'cohorts.sqlite'
        db = sqlite3.connect(path)
        db.executescript('''
            CREATE TABLE windows(replica,start,end,correct);
            CREATE TABLE requests(origin,admitted,done);
            INSERT INTO windows VALUES (0,50000,60000,1), (1,0,10000,1), (2,0,10000,0), (3,0,10000,1);
            INSERT INTO requests VALUES (0,50000,52000), (0,50000,58000), (0,50000,60000),
                        (0,50000,58000), (1,1000,NULL), (1,NULL,5000), (2,0,1000);
        ''')
        db.close()
        c = {'window': {'completion_count': 3},
             'origins': [{'origin': 0, 'scheduled': 4, 'window_completion_count': 3},
                         {'origin': 1, 'scheduled': 1}, {'origin': 3, 'scheduled': 0}]}
        result = sweep.with_output_gaps({'cohort': c}, self.root)
        first, silent = result['output_gaps']
        self.assertEqual((first['first_output_ms'], first['max_inter_output_ms'], first['terminal_gap_ms']),
                         (2, 6, 2))
        self.assertEqual(silent['max_gap_ms'], 10)
        self.assertIsNone(silent['first_output_ms'])
        m = sweep.metrics({'cohort': cohort(), 'output_gaps': result['output_gaps']}, row())
        self.assertEqual((m['origins_without_window_output'], m['max_origin_output_gap_ms']), (1, 10))
        self.assertIsNone(m['latest_first_output_ms'])
        c['window']['completion_count'] = 4
        with self.assertRaisesRegex(ValueError, 'counts'):
            sweep.with_output_gaps({'cohort': c}, self.root)

    def test_repeat_bounds_do_not_average_finisher_percentiles_or_failed_trials(self):
        good = row(metrics=sweep.metrics({'cohort': cohort()}, row()))
        partial = row(trial_id='b', repeat=1, metrics=sweep.metrics(
            {'cohort': cohort(goodput=40, complete=False)}, row()))
        bad = row(trial_id='c', repeat=2, status='failed', metrics=good['metrics'])
        unrun = row(trial_id='d', repeat=3, status='not_run')
        fault = row(trial_id='e', case='silent-first-leader', phase='fault', metrics=good['metrics'])
        report = sweep.export_reports({'rows': [good, partial, bad, unrun, fault]}, self.root)
        summary = json.loads(Path(report['summary']).read_text())
        self.assertEqual((report['trials'], report['groups']), (5, 2))
        self.assertEqual((summary['rows'][1]['unadmitted'], summary['rows'][1]['admitted_unfinished']),
                         (900, 900))
        group, separate = summary['by_rate']
        self.assertEqual((group['failed_trials'], group['unrun_trials'], group['partial_cohorts']), (1, 1, 1))
        self.assertEqual((group['goodput_tps_min'], group['goodput_tps'], group['goodput_tps_max']), (40, 60, 80))
        self.assertEqual((group['admission_p95_observed'], group['admission_p95_censored']), (1, 1))
        self.assertIsNone(group['admission_p95_ms'])
        self.assertEqual(group['admission_p95_lower_bound_ms'], 800)
        self.assertEqual(separate['admission_p95_ms'], 300)
        with Path(report['by_rate_csv']).open() as table:
            self.assertEqual(next(csv.DictReader(table))['admission_p95_ms'], '')

    def test_logs_replay_adaptive_decision_and_reject_phase_or_decision_tampering(self):
        plan = {'config': {
            'duration': {'measure_s': 30, 'drain_s': 10}, 'useful_transaction_bytes': 310,
            'committees': [4], 'protocols': ['raptr'], 'total_honest_input_tps': [100, 200],
            'repeats': 1, 'refinement': {'max_points': 1}, 'supplemental_points_or_reruns_per_curve': 0},
            'trials': [{'id': str(rate), 'nodes': 4, 'protocol': 'raptr', 'case': 'healthy',
                        'repeat': 0, 'total_honest_input_tps': rate} for rate in (100, 200)]}
        plan['plan_sha256'] = compact_campaign.digest(plan)
        state = {'sweep_schema': 1, 'identity': {'plan_sha256': plan['plan_sha256']},
                 'source': 'unshaped-loopback-v1',
                 'status': 'completed', 'rows': [], 'refinements': {}}

        def record(cell):
            trial = campaign_execute.trial_row(cell, plan)
            result = {'status': 'completed', 'cohort': cohort(rate=trial['rate'])}
            path = self.root / 'trials' / cell['id'] / 'result.json'
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(result))
            trial.update(status='completed', metrics=sweep.metrics(result, trial),
                         result={'sha256': hashlib.sha256(path.read_bytes()).hexdigest()})
            state['rows'].append(trial)

        for cell in plan['trials']:
            record(cell)
        decision = load_refinement.decide(plan, state['rows'], 4)
        self.assertEqual(decision['rates'], [150])
        state['refinements']['4'] = decision
        for cell in load_refinement.supplemental(plan, decision):
            record(cell)
        (self.root / 'plan.json').write_text(json.dumps(plan))
        filename = self.root / 'state.json'
        filename.write_text(json.dumps(state))
        self.assertEqual(LogParser(self.root).export()['groups'], 3)
        self.assertEqual(LogParser(self.root).network_modes, {'loopback'})
        changed = dict(plan, config=dict(plan['config'], useful_transaction_bytes=544))
        (self.root / 'plan.json').write_text(json.dumps(changed))
        with self.assertRaisesRegex(ParseError, 'plan changed'):
            LogParser(self.root)
        (self.root / 'plan.json').write_text(json.dumps(plan))
        filename.write_text(json.dumps(dict(state, refinements={}, rows=state['rows'][:2])))
        with self.assertRaisesRegex(ParseError, 'missing a refinement'):
            LogParser(self.root)
        state['rows'][-1]['phase'] = 'coarse'
        filename.write_text(json.dumps(state))
        with self.assertRaisesRegex(ParseError, 'phase'):
            LogParser(self.root)
        decision['rates'] = [160]
        filename.write_text(json.dumps(state))
        with self.assertRaisesRegex(ParseError, 'refinement'):
            LogParser(self.root)

    @unittest.skipUnless(importlib.util.find_spec('matplotlib'), 'matplotlib required for figure export')
    def test_multi_committee_figure_and_missing_measurement(self):
        rows = [row(nodes=n, rate=rate, metrics=sweep.metrics({'cohort': cohort(rate)}, row(rate=rate)))
                for n in (4, 10) for rate in (100, 200, 400, 800, 1600, 3200)]
        rows.append(row(status='not_run', case='silent-first-leader', rate=None))
        output = campaign_plot.render({'synthetic': True, 'rows': rows}, self.root, formats=['svg'])
        self.assertEqual((len(output['files']), output['rate_points']), (6, 6))
        svg = Path(output['files'][0]).read_text()
        for text in ('SYNTHETIC DATA', 'p99 latency', 'No measurement', '1 unrun', '3.2k', 'n = 4'):
            self.assertIn(text, svg)
        self.assertIn('Longest origin gap', Path(output['files'][1]).read_text())
        self.assertIn('Verified output (tx/s)', Path(output['files'][2]).read_text())


if __name__ == '__main__':
    unittest.main()

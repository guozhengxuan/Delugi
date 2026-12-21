"""Offline regression fixtures, never performance data."""
import csv
import hashlib
import json
import sqlite3
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'benchmark'))
from bench import decomposition
from bench.logs import LogParser, ParseError
from stage_summary import COMMON, LEADER, OriginStages, merge, trial_summary
import campaign_execute
import delugi_origin
import sweep_results

PROFILES = ('delugi', 'raptr', 'simpleit-mempool', 'commit-moonshot', 'autobahn')


def fixture(root):
    rows = []
    for rate in (4, 8):
        for index, protocol in enumerate(PROFILES):
            key = f'{protocol}-{rate}'
            run_id = hashlib.sha256(key.encode()).hexdigest()
            reports = []
            for replica in range(4):
                leader = protocol == 'commit-moonshot'
                s = OriginStages(protocol, replica, run_id, LEADER if leader else COMMON)
                s.add(0, (index+5)*100000, [200000, 400000] if leader else [50000, 200000, 400000])
                if rate == 8:
                    s.add(0, None if index == replica else 650000,
                          [300000, 550000] if leader else [100000, 250000, 500000])
                reports.append(s.report())
            done = sum(r['completed'] for r in reports)
            cohort = dict(scheduled=rate, admitted=rate, completed=done, unfinished=rate-done,
                          admission_to_output=dict.fromkeys(('p50','p95','p99'), dict(status='unavailable', value_ms=None)),
                          window=dict(unique_completion_tps=done-1, pending_at_end=rate-done+1))
            result = dict(status='completed', stage_run_id=run_id, origin_stages=reports, cohort=cohort)
            raw = json.dumps(result).encode()
            path = root/'trials'/key/'result.json'
            path.parent.mkdir(parents=True)
            path.write_bytes(raw)
            rows.append(dict(trial_id=key, protocol=protocol, nodes=4, rate=rate, case='healthy', repeat=1,
                             status='completed', result={'sha256': hashlib.sha256(raw).hexdigest()},
                             metrics=campaign_execute.metrics(result, protocol)))
    plan = dict(plan_sha256='a'*64, config=dict(duration=dict(measure_s=1), useful_transaction_bytes=250),
                trials=[dict(id=r['trial_id'], protocol=r['protocol'], nodes=4) for r in rows])
    state = dict(identity=dict(plan_sha256=plan['plan_sha256']), status='completed', rows=rows)
    (root/'plan.json').write_text(json.dumps(plan))
    (root/'state.json').write_text(json.dumps(state))


class SummaryTests(unittest.TestCase):
    def test_transaction_weighting_and_exclusion_reconciliation(self):
        a, b = [OriginStages('raptr', i, 'id') for i in range(2)]
        a.add(1000, 5000, [2000,3000,4000])
        for _ in range(3):
            b.add(1000, 9000, [3000,5000,7000])
        b.add(None, None, [])
        b.add(1000, None, [])
        b.add(1000, 9000, [None,5000,7000])
        b.add(1000, 9000, [4000,3000,7000])
        r = merge([a.report(),b.report()], 'raptr','id',[0,1])
        self.assertEqual([r[k] for k in ('scheduled','admitted','completed','covered')], [8,7,6,4])
        self.assertEqual(r['mean_ms'], 7)
        self.assertEqual([stage['mean_ms'] for stage in r['stages']], [1.75]*4)
        self.assertEqual(r['excluded'], dict(unadmitted=1,unfinished=1,missing_boundary=1,
                                              nonsequential_local_boundaries=1))
        empty = OriginStages('raptr', 0, 'id').report()
        self.assertIsNone(merge([empty],'raptr','id',[0])['mean_ms'])

    def test_wrong_run_population_or_arithmetic(self):
        a = OriginStages('delugi',0,'id')
        a.add(1,5,[2,3,4])
        r = a.report()
        for change in (dict(run_id='other'),dict(protocol='autobahn'),dict(replica=True),
                       dict(total_us=5),dict(covered=0),dict(covered=True),dict(excluded={'missing':1}),
                       dict(stages=list(reversed(r['stages'])))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                merge([dict(r,**change)],'delugi','id',[0])
        for reports in ([],[r,r],[r]):
            with self.assertRaises(ValueError):
                merge(reports,'delugi','id',[0,1])
        with self.assertRaises(ValueError):
            merge([r],'delugi','id',[0],expected=dict(scheduled=2,admitted=1,completed=1))
        with self.assertRaises(ValueError):
            trial_summary(dict(nonce='other',stage_run_id='id',origin_stages=[r],cohort=r),'delugi',1,{})

    def test_zero_input_raptr_repair_target_and_silent_leader(self):
        reports = [OriginStages('raptr', i, 'aa').report() for i in range(4)]
        trial = dict(origin_stages=reports, stage_run_id='aa', nonce='a', cohort=reports[0])
        self.assertEqual(trial_summary(trial,'raptr',4,dict(faulty_identities=[0]))['replicas'],4)
        with self.assertRaises(ValueError):
            trial_summary(trial,'raptr',4,dict(faulty_identities=[1]))
        reports.pop(1)
        self.assertEqual(trial_summary(trial,'raptr',4,dict(faulty_identities=[1]))['replicas'],3)

    def test_fabric_budget_preview_never_runs_lease(self):
        import fabfile
        with tempfile.TemporaryDirectory() as root, patch.object(fabfile,'Bench') as bench, \
                patch('bench.monitored.supervise') as run, patch('bench.monitored.validate') as validate, \
                patch.object(fabfile,'show') as show:
            approval = Path(root)/'auth.json'
            approval.write_text(json.dumps(dict(budget_fen=35000,monitored_budget=dict(stop_fen=33500))))
            bench.return_value.settings.root = Path(root)/'new'
            validate.return_value = [dict(maximum_instances=10,region=str(i)) for i in range(5)]
            fabfile.monitored.body(None,str(approval),check_only=True)
            run.assert_not_called()
            self.assertEqual(show.call_args.args[0]['nodes'],50)
            self.assertTrue(show.call_args.args[0]['no_cloud_calls'])

    def test_guest_own_credit_and_exact_digest(self):
        inst = [9]*32
        def event(name,t,**detail):
            return dict(event=name, at_us=t, round=1, detail=detail)
        events = [event('run_context',0,instance=inst),event('batch_sealed',2,exact_batch_id='b'),
                  event('proposal_validated',3,digest='different'),event('proposal_validated',4,digest='d'),
                  event('classified',6,status={'Commit':'d'}),event('prefix_release',7,digest='d'),
                  event('payload_ready',8),event('batch_materialized',9,exact_batch_id='b')]
        trace = dict(events=events,dropped=0,replica=0,schema='delugi-causal-trace-v2')
        request = dict(id='local',origin=0,scheduled_us=0,admitted_us=1,materialized_us=10)
        output = dict(id='local',origin=0,materialized_us=10,exact_batch_id='b')
        r = delugi_origin.reduce_origin(0,inst,0,5,trace,
                [request,dict(request,id='end',scheduled_us=5)], [dict(output,origin=1),output,dict(output,materialized_us=11)])
        self.assertEqual([v['sum_us'] for v in r['stages']], [1,2,2,4])
        with self.assertRaisesRegex(ValueError, 'different runs'):
            delugi_origin.reduce_origin(0,[1]*32,0,5,trace,[],[])
        with self.assertRaisesRegex(ValueError,'incomplete'):
            delugi_origin.reduce_origin(0,inst,0,5,dict(trace,dropped=1),[],[])

    def test_hash_checked_figure_all_protocols_and_partial_coverage(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            fixture(root)
            result = decomposition.render(LogParser(root),root/'figure')
            self.assertEqual((result['trials'],result['plotted'],result['complete']),(10,10,6))
            for p in result['files']:
                self.assertGreater(Path(p).stat().st_size,100)
            with (root/'figure/decomposition.csv').open() as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows),38)
            self.assertEqual({row['protocol'] for row in rows},set(PROFILES))
            partial = next(r for r in rows if r['coverage']=='partial')
            self.assertEqual((partial['covered'],partial['scheduled'],partial['goodput_tps']),('7','8','6'))
            trial = root/'trials/raptr-4/result.json'
            tampered = json.loads(trial.read_text())
            tampered['origin_stages'][0]['total_us'] += 1
            trial.write_text(json.dumps(tampered))
            with self.assertRaisesRegex(ParseError,'changed'):
                LogParser(root)
            state = json.loads((root/'state.json').read_text())
            state['rows'][1]['result']['sha256'] = hashlib.sha256(trial.read_bytes()).hexdigest()
            (root/'state.json').write_text(json.dumps(state))
            with self.assertRaisesRegex(ParseError,'stage sums'):
                LogParser(root)

    def test_old_results_and_failed_trials_have_no_synthetic_stage_values(self):
        class Parser:
            stages = {}
            rows = [dict(status='failed',trial_id='a'),dict(status='passed',trial_id='b')]
        rows = list(decomposition._records(Parser()))
        self.assertEqual([r['coverage'] for r in rows], ['failed','unavailable'])
        self.assertFalse(any('mean_ms' in r for r in rows))

    def test_local_reduction_and_signed_manifest_binding(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            manifest = dict(status='verified',protocol='commit-moonshot',controls={'max_block_bytes':1234},
                            stage_run_id='id',origin_stages=[OriginStages('commit-moonshot',0,'id',LEADER).report()],
                            reduction=dict(cohort=dict(completed=0,scheduled=0,admitted=0)))
            (path/'manifest.json').write_text(json.dumps(manifest))
            with patch.object(sweep_results,'with_output_gaps',side_effect=lambda r,d:r):
                result = sweep_results.local_result('commit-moonshot', path)
            self.assertIsNone(trial_summary(result,'commit-moonshot',1,{})['mean_ms'])
            self.assertEqual(result['local_manifest_sha256'], hashlib.sha256((path/'manifest.json').read_bytes()).hexdigest())

    def test_stage_endpoint_replay_uses_scheduled_cohort_through_drain(self):
        with tempfile.TemporaryDirectory() as root:
            db = sqlite3.connect(Path(root)/'cohort.sqlite')
            db.executescript('''
                CREATE TABLE windows(replica, start, end, correct);
                INSERT INTO windows VALUES (0, 100, 200, 1);
                CREATE TABLE requests(origin, scheduled, admitted, done);
                INSERT INTO requests VALUES (0, 99, 99, 120), (0, 100, 110, 220), (0, 200, 200, 250);
            ''')
            db.close()
            s = OriginStages('raptr',0,'r')
            s.add(110,220,[130,150,180])
            result = dict(origin_stages=[s.report()],cohort=dict(origins=[dict(origin=0,scheduled=1)],
                                                                 window=dict(completion_count=1)))
            self.assertEqual(sweep_results.with_output_gaps(result,root)['output_gaps'][0]['outputs'],1)
            result['origin_stages'][0]['total_us'] -= 1
            with self.assertRaisesRegex(ValueError,'durations'):
                sweep_results.with_output_gaps(result,root)


if __name__ == '__main__':
    unittest.main()

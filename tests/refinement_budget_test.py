"""Simulate the five-protocol monitored workload without a fleet or a live account."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'benchmark'))
from bench.logs import LogParser
import campaign_execute as engine
import load_refinement
import refinement_budget as budget
import run_sweep


class MeteredSweep(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.output = Path(root.name)/'campaign'
        params = json.loads((ROOT/'benchmark/parameters.monitored-n50.example.json').read_text())
        self.plan = run_sweep.plan_for(params)
        self.assertEqual((self.plan['trial_count'], self.plan['maximum_trial_count']), (20, 30))
        self.assertTrue(self.plan['config']['protocol_options']['delugi']['compact_vote'])
        # Synthetic throughput counters carry no signed consensus evidence.
        self.enterContext(patch('sweep_results.check_controls'))
        self.enterContext(patch('campaign_plot.render', return_value={}))
        self.calls = []
        self.lease = 3000
        self.cost = 100
        self.elapsed = 100000
        self.sequence = 0

    def sample(self):
        self.sequence += 1
        return dict(sequence=self.sequence, elapsed_ms=self.elapsed + 100*self.sequence, estimated_fen=self.cost)

    def execute(self):
        owner = self

        class Backend:
            def acquire(self, n): pass
            def publish(self, n, p): pass
            def release(self, n): return {'closed': True}
            def remaining(self, n): return owner.lease

            def run(self, resolved, output):
                rate = resolved['effective']['total_honest_input_tps']
                owner.calls.append((resolved['protocol'], rate))
                owner.cost += 100
                owner.elapsed += 20000
                tps = min(rate, 50000)
                return dict(status='completed', cohort=dict(scheduled=rate*10, admitted=rate*10,
                            completed=rate*10, window=dict(unique_completion_tps=tps, completion_count=tps*10)))

        return engine.execute(self.plan, {}, self.output, backend_factory=lambda *_: Backend(),
                              validate=lambda *_: {}, minimum_remaining_s=600, refinement_meter=self.sample)

    def test_only_one_group_fits_and_replay_rechecks_the_decision(self):
        self.cost = 30600
        state = self.execute()
        self.assertEqual(state['status'], 'completed_with_unrun_cells', state.get('error'))
        self.assertEqual(len(self.calls), 25)
        self.assertEqual(len(state['rows']), 30)
        first, second = state['refinement_admissions'].values()
        self.assertEqual(first['bracket'], [50000, 100000])
        self.assertEqual((first['projected_fen'], first['available_fen']), (550, 900))
        self.assertTrue(first['admitted'])
        self.assertFalse(second['admitted'])
        self.assertEqual(second['available_fen'], 400)
        self.assertEqual({p for p, rate in self.calls if rate == first['rate']},
                         set(self.plan['config']['protocols']))
        self.assertFalse(any(rate == second['rate'] for _, rate in self.calls))
        self.assertEqual(sum(r['status'] == 'not_run' for r in LogParser(self.output).rows), 5)
        self.assertIn('insufficient estimated budget', (self.output/'results.csv').read_text())
        self.calls.clear()
        self.assertEqual(self.execute()['status'], state['status'])
        self.assertFalse(self.calls)
        for target, update in [(first, dict(projected_fen=100)), (second, dict(admitted=True)),
                               (state['rows'][-1], dict(status='completed')),
                               (state['rows'][1]['meter']['after'], dict(sequence=1))]:
            with patch.dict(target, update), self.assertRaises(ValueError):
                load_refinement.trials(self.plan, state)
        del state['refinement_admissions'][str(second['rate'])]
        with self.assertRaisesRegex(ValueError, 'missing refinement'):
            load_refinement.trials(self.plan, state)

    def test_all_groups_fit(self):
        state = self.execute()
        self.assertEqual(state['status'], 'completed', state.get('error'))
        self.assertEqual(len(self.calls), 30)
        self.assertTrue(all(d['admitted'] for d in state['refinement_admissions'].values()))

    def test_equality_does_not_spend_the_reserve(self):
        self.cost = 30950
        state = self.execute()
        self.assertEqual(len(self.calls), 20)
        self.assertEqual([d['available_fen'] for d in state['refinement_admissions'].values()], [550, 550])
        self.assertTrue(all('budget' in r['error'] for r in state['rows'][20:]))

    def test_lease_guard_and_monitor_clock_are_independent(self):
        self.lease = 700
        state = self.execute()
        self.assertEqual(len(self.calls), 20)
        self.assertTrue(all('time' in r['error'] for r in state['rows'][20:]))
        self.lease, self.elapsed, self.output = 3000, 1900000, self.output.parent/'second'
        self.calls.clear()
        self.assertEqual(self.execute()['status'], 'completed_with_unrun_cells')
        self.assertEqual(len(self.calls), 20)

    def test_repeated_and_fault_cells_are_reserved_by_protocol(self):
        # More expensive upper endpoint, slower lower endpoint.
        plan = copy.deepcopy(self.plan)
        plan['config'].update(protocols=['raptr'], repeats=2)
        plan['trials'] = [dict(protocol='raptr', case='silent-first-leader')]
        def sample(i, cost, ms):
            return dict(sequence=i, elapsed_ms=ms, estimated_fen=cost)
        rows = [dict(phase='coarse', protocol='raptr', rate=low,
                     meter=dict(before=sample(i, 100*i, 1000*i),
                                after=sample(i+1, 100*i+cost, 1000*i+ms)))
                for i, low, cost, ms in [(1, 50000, 20, 800), (3, 100000, 39, 200)]]
        result = budget.project(plan, rows, 80000, sample(5, 500, 5000), 2000000, budget.policy(plan, 600))
        self.assertEqual((result['projected_fen'], result['projected_ms']), (129, 2640))

    def test_bad_reading_stops_before_more_work(self):
        with patch.object(self, 'sample', return_value=dict(sequence=1, estimated_fen=50, elapsed_ms=100)):
            state = self.execute()
        self.assertEqual(state['status'], 'failed')
        self.assertIn('nonmonotonic', state['error'])
        self.assertEqual(len(self.calls), 1)
        self.assertTrue(state['fleets']['50']['closed'])
        self.assertEqual(LogParser(self.output).rows[0]['status'], 'completed')
        self.assertTrue(all(row['status'] == 'not_run' for row in state['rows'][1:]))

"""Synthetic controller tests, with no host acquisition or paid calls."""
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'benchmark')]
from bench import monitored
from bench.logs import LogParser
import alibaba_deployment as cloud
import campaign_budget
import campaign_execute as engine
import load_refinement as refinement
import refinement_budget as budget
import run_sweep


class ProtocolRefinement(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.params = json.loads((ROOT/'benchmark/configs/sweep.parameters.json').read_bytes())
        self.params['specification'] = dict(manifest='provenance/spec-2026-12-17.json',
                                            paper_repository='results/local/healthy-8vcpu/spec-dec17')
        self.bench = self.params['bench']
        self.bench.update(nodes=[31], protocols=['autobahn', 'raptr', 'simpleit-mempool'],
                          rate=[100, 200, 300], duration=30, runs=1, drain=5,
                          refinement=dict(scope='protocol', max_points=2, min_step_tps=10))
        self.caps = {'autobahn': 114, 'raptr': 265, 'simpleit-mempool': 300}
        self.calls = []
        self.fleet = []
        self.sequence = 0
        self.cost = 2000
        # Counters exercise the real reducer. These simulated successes do
        # not include native receipts or assert any performance result.
        self.enterContext(patch('sweep_results.check_controls'))
        self.enterContext(patch('campaign_plot.render', return_value={}))

    def plan(self):
        return run_sweep.plan_for(self.params)

    def sparse(self):
        self.bench['schedule'] = [dict(protocol=p, rate=r) for p,r in [
            ('autobahn',100), ('raptr',200), ('autobahn',200),
            ('simpleit-mempool',300), ('raptr',300)]]

    def sample(self):
        self.sequence += 1
        return dict(sequence=self.sequence, elapsed_ms=self.sequence*10_000, estimated_fen=self.cost)

    def execute(self, metered=False, directory='sweep'):
        owner = self

        class Backend:
            def acquire(self,n): owner.fleet.append(('acquire', n))
            def release(self,n): owner.fleet.append(('release', n)); return dict(closed=True)
            def publish(self,n,protocol): pass
            def remaining(self,n): return 2_000

            def run(self, resolved, output):
                protocol = resolved['protocol']
                rate = resolved['effective']['total_honest_input_tps']
                owner.calls.append((protocol,rate))
                owner.cost += 100
                tps = min(rate, owner.caps[protocol])
                return dict(status='completed', cohort=dict(scheduled=rate*30, admitted=rate*30,
                            completed=rate*30, window=dict(unique_completion_tps=tps, completion_count=tps*30)))

        result = engine.execute(self.plan(), {}, self.root/directory, backend_factory=lambda *_: Backend(),
                                validate=lambda *_: {}, minimum_remaining_s=600,
                                refinement_meter=self.sample if metered else None)
        self.assertTrue(result['status'].startswith('completed'), result.get('error'))
        return result

    def test_sequential_midpoint_chooses_opposite_halves_and_skips_linear_protocol(self):
        self.bench['runs'] = 2
        state = self.execute()
        self.assertEqual(self.fleet, [('acquire',31), ('release',31)])
        self.assertEqual(len(self.calls), 26)
        self.assertEqual(self.calls[18:], [('autobahn',150)]*2 + [('raptr',250)]*2
                         + [('autobahn',125)]*2 + [('raptr',275)]*2)
        self.assertEqual(len(set(r['trial_id'] for r in state['rows'])), 26)
        self.assertEqual(state['refinements']['31']['curves']['simpleit-mempool']['skipped'],
                         'below slope threshold')
        self.assertEqual(len(LogParser(self.root/'sweep').rows), 26)
        self.calls.clear()
        self.execute()
        self.assertFalse(self.calls)
        self.assertEqual(len(self.fleet), 2)

    def test_schedule_owns_its_coarse_subset_and_tampered_decisions_cannot_replay(self):
        self.sparse()
        plan = self.plan()
        self.assertEqual((plan['trial_count'], plan['maximum_trial_count']), (5, 9))
        state = self.execute()
        self.assertEqual(self.calls[5:], [('autobahn',150),('raptr',250),('autobahn',125),('raptr',275)])
        self.assertEqual(len(LogParser(self.root/'sweep').rows), 9)
        for key, value in [('rate',235), ('protocol','simpleit-mempool'), ('bracket',[100,300])]:
            with patch.dict(state['refinements']['31']['groups'][3], {key:value}):
                with self.assertRaisesRegex(ValueError, 'saved refinement'):
                    refinement.trials(plan,state)
        first = refinement.decide(plan,state['rows'][:5],31)
        partial = dict(state, status='running', rows=state['rows'][:7], refinements={'31':first})
        self.assertEqual(len(refinement.trials(plan,partial)),7)
        with self.assertRaisesRegex(ValueError, 'saved refinement'):
            refinement.trials(plan,dict(partial,status='completed'))
        # Crash after both first decisions, before a second decision was saved.
        resumed = list(engine.dispatch_order(plan,partial,31,self.root/'resume.json'))
        self.assertEqual([t['id'] for t in resumed],[r['trial_id'] for r in state['rows'][7:]])
        self.assertEqual(partial['refinements'],state['refinements'])

    def test_bad_windows_do_not_nominate_extra_work(self):
        self.sparse()
        plan = self.plan()
        rows = self.execute()['rows']
        for k,v in [('scheduled',1),('goodput_tps',float('nan')),('measurement_completion_count',1),
                    ('completed',5), ('completed',3001), ('admitted',100), ('admitted',3001)]:
            with patch.dict(rows[0]['metrics'], {k:v}), self.assertRaises(ValueError):
                refinement.decide(plan,rows,31)
        for bad in (rows[1:], [*rows,rows[0]]):
            with self.assertRaises(ValueError):
                refinement.decide(plan,bad,31)
        for i in (0,5):
            with patch.dict(rows[i],status='failed',metrics=None):
                names = [g['protocol'] for g in refinement.decide(plan,rows,31)['groups']]
                self.assertEqual(names.count('raptr'),2)
                self.assertEqual(names.count('autobahn'),int(i==5))

    def test_fresh_meter_skips_expensive_cells_without_spending_another_protocol_budget(self):
        self.sparse()
        self.cost = 32790  # five coarse trials cost 500, leaving 210 before the stop
        state = self.execute(metered=True)
        self.assertEqual(self.calls[5:], [('autobahn',150)])
        self.assertEqual(state['status'],'completed_with_unrun_cells')
        records = state['refinement_admissions']
        self.assertEqual(list(records),['autobahn@150','raptr@250','autobahn@125'])
        self.assertEqual([r['projected_fen'] for r in records.values()],[110]*3)
        self.assertEqual([r['admitted'] for r in records.values()],[True,False,False])
        self.assertEqual(len(LogParser(self.root/'sweep').rows),8)
        self.calls.clear()
        self.execute(metered=True)
        self.assertFalse(self.calls)
        with patch.dict(records['autobahn@125'],admitted=True), self.assertRaises(ValueError):
            refinement.trials(self.plan(),state)

    def test_same_rate_different_protocols_need_distinct_admissions(self):
        self.caps['raptr'] = 114
        state = self.execute(metered=True)
        self.assertEqual(set(state['refinement_admissions']),
                         {'autobahn@150','autobahn@125','raptr@150','raptr@125'})
        self.assertEqual(len(self.calls),13)

    def test_rejects_changed_treatments_too_many_points_or_incompatible_meter(self):
        self.sparse()
        for options in ({'scope':'typo'}, {'max_points':3}, {'scope':'shared'}):
            with patch.dict(self.bench['refinement'],options), self.assertRaises(ValueError):
                self.plan()
        with patch.dict(self.bench['schedule'][0],tcp_window={'retain_after_idle':True,'sample_ms':100}):
            with self.assertRaises(ValueError):self.plan()
        with self.assertRaises(ValueError): budget.policy(self.plan(),599)
        with self.assertRaises(ValueError): monitored._check_six_trials(self.plan()['config'])
        with patch.dict(self.bench,nodes=[50]), self.assertRaises(ValueError):
            budget.policy(self.plan(),600)
        with patch.dict(self.bench['refinement'],min_step_tps=51):
            self.assertEqual(self.execute()['refinements']['31']['groups'],[])

    def test_31_budget_needs_new_plan_and_unused_ledger(self):
        import fabric_n50_monitor_test as fixtures
        fixture = fixtures.FiftyHostMonitorTest()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.switch_to_31()
        fixture.settings.data.update(timeouts=dict(minimum_remaining_s=600))
        fixture.bench.plan = self.plan()
        fixture.auth.update(plan_sha256=fixture.bench.plan['plan_sha256'],
                            monitored_budget=cloud.N31_EXTENDED_POLICY)
        digest = campaign_budget.digest(fixture.auth)
        book = campaign_budget.Ledger(self.root/'meter.json')
        book.initialize(35_000, digest)
        for plan, path in zip(fixture.plans, fixture.paths):
            plan.update(monitored_budget=fixture.auth['monitored_budget'],
                        campaign_budget=dict(path=str(book.path), authorization_sha256=digest))
            cloud.save(Path(path), plan)
        self.assertEqual(len(monitored.validate(fixture.bench, fixture.auth)), 5)
        with patch.dict(fixture.auth, plan_sha256='a'*64), self.assertRaises(ValueError):
            monitored.validate(fixture.bench, fixture.auth)
        with patch.dict(fixture.auth, monitored_budget=cloud.N31_SIX_POLICY), self.assertRaises(ValueError):
            monitored.validate(fixture.bench, fixture.auth)
        book.reserve('spent', 1000, digest)
        with self.assertRaisesRegex(ValueError, 'fresh'):
            monitored.validate(fixture.bench, fixture.auth)
        fixture.ctx.Process.assert_not_called()

    def test_31_meter_requires_current_full_fleet_prior_and_stop(self):
        record = dict(metered_hosts=31, includes_private=True, prior_setup_fen=1000, compute_fen=500,
                      traffic_fen=3000, estimated_fen=4500, elapsed_ms=2500000, sequence=34)
        def reading(_):
            return dict(record,poll_started_ns=time.monotonic_ns())
        with patch.object(monitored,'read',reading):
            def sample():return monitored.refinement_sample(self.root,lambda:True,1000,31)
            self.assertEqual(sample()['sequence'],34)
            for change in (dict(metered_hosts=30),dict(prior_setup_fen=0),dict(includes_private=False)):
                with patch.dict(record,change), self.assertRaises(RuntimeError):sample()
            with patch.dict(record,elapsed_ms=3300000), self.assertRaises(TimeoutError):sample()
            with patch.dict(record,estimated_fen=33500,traffic_fen=32000), self.assertRaises(RuntimeError):sample()


if __name__ == '__main__':
    unittest.main()

"""Offline tests for planned, supplemental and resumed sweep cells."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import campaign_execute as engine
import compact_campaign
import load_refinement as refinement
import moonshot_budget
import run_sweep


class Refinement(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        files = []
        (self.root/'protocol').mkdir()
        for base in ('ordering', 'dissemination'):
            name = 'protocol/'+base+'.tex'
            (self.root/name).write_bytes(base.encode())
            files.append({'path':name,'bytes':len(base),'sha256':hashlib.sha256(base.encode()).hexdigest()})
        manifest = self.root/'spec.json'
        manifest.write_text(json.dumps({'schema':2,'review_status':'reviewed','files':files,
                'wire_profile':compact_campaign.spec_provenance.RECOVERY_WIRE_PROFILE}))
        self.params = json.loads((ROOT/'benchmark/configs/sweep.parameters.json').read_text())
        self.params['specification'] = {'manifest':str(manifest), 'paper_repository':str(self.root)}

    def test_all_profiles_budget_integer_schedule_and_constraints(self):
        plan = run_sweep.plan_for(self.params)
        self.assertEqual((plan['trial_count'], plan['maximum_trial_count']), (144,216))
        self.assertEqual(set(plan['config']['protocols']), set(compact_campaign.ALL_PROTOCOLS))
        self.params['bench']['nodes'] = [50]
        with self.assertRaisesRegex(ValueError,'3f'):
            run_sweep.plan_for(self.params)
        self.params['bench']['protocols'].remove('delugi')
        # The explicit n=50 Moonshot extension participates on the same grid.
        self.assertEqual(run_sweep.plan_for(self.params)['trial_count'],126)
        self.params['bench']['protocols'].remove('commit-moonshot')
        self.assertEqual(run_sweep.plan_for(self.params)['trial_count'],108)

    def test_invalid_policy_fails_before_trial(self):
        for policy in (None, {}, {'max_points':True}, {'max_points':17}, {'max_points':1,'extra':1},
                       {'max_points':1,'min_step_tps':0}, {'max_points':1,'min_slope_drop':float('nan')}):
            self.params['bench']['refinement'] = policy
            with self.assertRaises(ValueError):
                run_sweep.plan_for(self.params)
        self.params['bench'].update(refinement={'max_points':1}, rate=10)
        with self.assertRaisesRegex(ValueError, 'at least two'):
            run_sweep.plan_for(self.params)

    def test_all_profiles_reach_their_remote_drivers(self):
        plan = run_sweep.plan_for(self.params)
        cells = {r['protocol']: r for r in engine.adapters.resolve_plan(plan)}
        self.assertEqual(set(cells), set(compact_campaign.ALL_PROTOCOLS))
        catalog = {'common': {'local_verifier': 'local'}}
        mode = 'observed-wan-v1'
        for p, cell in cells.items():
            with self.subTest(p=p):
                reply = dict(status='completed', protocol=p)
                if p in ('delugi', 'raptr', 'commit-moonshot'):
                    target = 'moonshot_remote.run' if p == 'commit-moonshot' else 'common_sustained_remote.run_' + p
                    with patch(target, return_value=reply) as driver:
                        engine.run_published(cell, 'published', self.root, catalog, mode)
                        args = ('local',) if p == 'delugi' else ()
                        driver.assert_called_once_with(cell, 'published', *args, self.root, network_mode=mode, persist_result=False)
                else:
                    with patch('remote_native.plan') as prepare, patch('remote_native.execute', return_value=reply) as execute:
                        engine.run_published(cell, 'published', self.root, catalog, mode)
                        settings = prepare.call_args.args[1]
                        self.assertEqual(settings['network']['mode'], mode)
                        self.assertEqual(settings['rate'], cell['effective']['total_honest_input_tps'])
                        execute.assert_called_once_with(prepare.return_value, self.root, persist_result=False)
                path = self.root / 'result.json'
                self.assertEqual(engine.read_trial_result(path, engine.prep.sha(path)), reply)

    def test_flat_interval_and_repetitions_do_not_create_false_bend(self):
        plan = run_sweep.plan_for(self.params)
        rows = []
        for trial in plan['trials']:
            row = engine.trial_row(trial,plan)
            row.update(status='passed', metrics={'goodput_tps':0 if row['repeat']==0 else row['rate'],
                                                'scheduled':row['rate']*60})
            rows.append(row)
        self.assertEqual(refinement.decide(plan,rows,10)['rates'], [])
        with self.assertRaisesRegex(ValueError,'every planned'):
            refinement.decide(plan,rows[:-1],10)
        for row in rows:
            if row['rate']>=16000 and row['protocol']=='raptr':
                row['metrics']['goodput_tps'] = 10200 if row['rate']==16000 else 10500
        decision = refinement.decide(plan, rows, 10)
        self.assertEqual(decision['rates'],[10000,12000,14000])
        self.assertEqual(len(refinement.supplemental(plan,decision)),72)
        state={'rows':rows,'refinements':{'10':decision}}
        self.assertEqual(len(refinement.trials(plan,state)),216)
        decision['rates'][0]=12345
        with self.assertRaisesRegex(ValueError,'saved refinement'):
            refinement.trials(plan,state)

    @patch('campaign_plot.render',return_value={})
    def test_shared_refinement_reuses_fleet_and_precedes_faults(self, _plot):
        self.params['bench'].update(nodes=[4,10],protocols=['autobahn-blips','commit-moonshot'],
            rate=[100,200],runs=2,refinement={'max_points':2,'min_step_tps':40},
            cases=['healthy','silent-first-leader'], faults=1, fault_rate=60)
        plan = run_sweep.plan_for(self.params)
        events = []
        class Fixture:
            def __init__(self,*args): pass
            def acquire(self,n):events.append(('acquire',n))
            def publish(self,n,p):pass
            def remaining(self,n):return 10000
            def release(self,n):events.append(('release',n))
            def run(self, resolved, output):
                rate = resolved['effective']['total_honest_input_tps']
                n = resolved['nodes']
                events.append((resolved['protocol'],n,rate))
                tps = min(rate,110) if n==4 and resolved['protocol']=='autobahn-blips' else rate
                # All complete by drain. Only the measurement window reveals the bend.
                result = {'status':'completed','cohort':{'scheduled':rate*60,'admitted':rate*60,
                    'completed':rate*60,'window':{'unique_completion_tps':tps,'completion_count':tps*60}}}
                if resolved['protocol']=='commit-moonshot':
                    result['controls']=moonshot_budget.native_limit(resolved['effective']['proposal_budget'])
                return result
        output = self.root/'sweep'
        def execute():
            return engine.execute(plan,{},output,backend_factory=Fixture,validate=lambda p,a:{})
        state = execute()
        self.assertEqual(state['status'],'completed',state.get('error'))
        self.assertEqual(state['refinements']['4']['rates'],[150])
        self.assertEqual(state['refinements']['10']['rates'],[])
        self.assertEqual(len(state['rows']),28)
        cells = [r for r in state['rows'] if r['nodes']==4]
        self.assertEqual([r['phase'] for r in cells],['coarse']*8+['refined']*4+['fault']*4)
        self.assertEqual(len({r['trial_id'] for r in cells}),16)
        self.assertEqual(events.count(('acquire',4)),1)
        self.assertEqual(events.count(('release',4)),1)
        self.assertTrue((output/'by-rate.csv').is_file())
        events.clear()
        self.assertEqual(execute()['status'],'completed')
        self.assertFalse(events)
        (output/'state.json').write_text(json.dumps(dict(state, rows=state['rows'][:-1])))
        with self.assertRaisesRegex(ValueError,'missing trials'):
            execute()
        self.assertFalse(events)
        altered = copy.deepcopy(state)
        altered['refinements']['4']['rates'] = [145]
        (output/'state.json').write_text(json.dumps(altered))
        with self.assertRaisesRegex(ValueError,'saved refinement'):
            execute()
        self.assertFalse(events)
        (output/'state.json').write_text(json.dumps(state))
        Path(cells[0]['result']['path']).write_text('{}')
        with self.assertRaisesRegex(ValueError,'changed'):
            execute()
        self.assertFalse(events)


if __name__ == '__main__':
    unittest.main()

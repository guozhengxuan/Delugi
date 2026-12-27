"""Offline supervised-policy regressions. Only temporary fixtures and fake NIC pipes."""
import copy
import hashlib
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

import fabric_n50_monitor_test as fleets
import fabric_traffic_watch_test as pipes
from bench import monitored
from bench.config import read, ROOT
import alibaba_deployment as cloud
import aliyun_policy as policy
import campaign_budget
import campaign_execute
import refinement_budget
import run_sweep


def six_plan(rates=(35000,75000), *, schedule=False):
    params = read(ROOT/'benchmark/parameters.monitored-n31.example.json')
    bench = params['bench']
    bench['protocols'].append('mysticeti-c')
    params['node']['protocol_options']['mysticeti-c'] = dict(startup_seconds=30)
    bench['rate'] = list(rates)
    if schedule:
        bench['schedule'] = [dict(protocol=p,rate=rates[i%len(rates)])
                             for i,p in enumerate(bench['protocols'])]
    return run_sweep.plan_for(params)


class SupervisedPolicy(unittest.TestCase):
    def setUp(self):
        f = self.f = fleets.FiftyHostMonitorTest()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.switch_to_31()
        f.settings.data['timeouts'] = dict(minimum_remaining_s=640)
        self.path = f.root.parent/'new-ledger.json'
        self.limits = policy.policy(31, 90103, 88200, 3210, 640)
        self.plan = six_plan()
        self.kwargs = dict(approval_sha256='a'*64, trial_fen=1900, trial_seconds=105)

    def authorization(self, **changes):
        return policy.authorization(self.plan, self.limits, self.path, **(self.kwargs | changes))

    def bind(self, **changes):
        f = self.f
        f.bench.plan = self.plan
        f.auth = self.authorization(**changes)
        digest = campaign_budget.digest(f.auth)
        f.book = campaign_budget.Ledger(self.path)
        f.book.initialize(f.auth['budget_fen'], digest)
        for lease,path in zip(f.plans,f.paths):
            compute, traffic, _ = policy.allocation(self.limits, lease['region'], lease['instance_type'])
            lease['shared_bandwidth']['traffic_budget_cny'] = traffic
            lease.update(budget_cny=compute, monitored_budget=self.limits,
                         campaign_budget=dict(path=str(self.path), authorization_sha256=digest))
            cloud.save(path, lease)
        return monitored.validate(f.bench, f.auth)

    def test_fresh_plan_bound_six_protocol_grid(self):
        leases = self.bind()
        self.assertEqual(self.plan['trial_count'], 12)
        self.assertEqual(sum(map(cloud.reservation_fen, leases)),90103)
        self.assertFalse(cloud.pooled_policy(self.limits,50))
        with self.assertRaisesRegex(ValueError,'live traffic'):
            cloud.require_monitor(leases[0])
        for obj, update in [(self.plan['trials'][3], dict(total_honest_input_tps=45000)),
                            (self.f.auth, dict(approval_sha256='c'*64)),
                            (self.f.auth, dict(ledger_path=str(self.path)+'2')),
                            (self.f.auth, dict(trial_seconds=32)),
                            (self.f.auth, dict(trial_fen=1)),
                            (self.f.settings.data['timeouts'],dict(minimum_remaining_s=600))]:
            with self.subTest(update=update), patch.dict(obj,update), self.assertRaises(ValueError):
                monitored.validate(self.f.bench,self.f.auth)
        self.f.book.reserve('spent',10,'a'*64)
        with self.assertRaisesRegex(ValueError,'single-use'):
            monitored.validate(self.f.bench,self.f.auth)

    def test_arbitrary_high_rates_shared_grid_and_50_host_refinement(self):
        self.plan = six_plan((100000,150000,200000,500000))
        self.assertEqual(self.plan['trial_count'],24)
        policy.validate(self.plan,self.authorization())
        params = read(ROOT/'benchmark/parameters.monitored-n50.example.json')
        params['bench']['protocols'].append('mysticeti-c')
        params['node']['protocol_options']['mysticeti-c'] = {'startup_seconds':30}
        self.plan = run_sweep.plan_for(params)
        self.limits = dict(self.limits,nodes=50)
        self.f.bed['overlay']['nodes'] = 50
        self.f.settings.data['testbeds'] = {'50':self.f.bed}
        for p in self.f.plans:
            p.update(maximum_instances=10)
        self.assertEqual(len(self.bind()),5)
        self.assertEqual(self.plan['maximum_trial_count'],36)
        with self.assertRaisesRegex(ValueError,'committee|match|budget'):
            refinement_budget.policy(self.plan,640,dict(self.limits,nodes=31))

    def test_bound_reconciliation_and_ledger_cannot_reprice_after_approval(self):
        ref = {'reconciliation':{'path':str(self.path.parent/'synthetic-bill.json'),'sha256':'c'*64}}
        with patch('aliyun_reconcile.verify',return_value={
                'opening_fen':62000,'prior_teardown_sha256':'f'*64}) as verify:
            self.bind(prior_setup_fen=62000,proof=ref)
            verify.assert_called_with(ref['reconciliation'])
            verify.return_value['opening_fen'] = 62001
            with self.assertRaisesRegex(ValueError,'reconciliation'):
                monitored.validate(self.f.bench,self.f.auth)

    def test_ordered_schedule_and_partial_meter(self):
        self.plan = six_plan(schedule=True)
        self.bind()
        self.assertEqual(len(self.plan['trials']),6)
        f = self.f
        detail = {'sequence':3,'pending_replicas':[9]}
        f.meter.return_value.__enter__.return_value.timeout_detail = detail
        # Delay the next enrollment so the third poll still covers only 13 hosts.
        def partial(path):
            value = read(path)
            return value[:13] if Path(path).name == 'meter-hosts.json' else value
        with patch.object(monitored, 'read', partial):
            gate,meter = f.simulate([f.row(1,7),f.row(2,13),TimeoutError('heartbeat')],TimeoutError,'heartbeat')
        self.assertEqual(gate.set.call_count,2)
        self.assertEqual((meter.timeout_s,meter.max_gap_s),(5,6))
        self.assertEqual(read(f.root/'stop.json')['heartbeat'],detail)
        self.assertEqual(read(f.root/'start.json')['authorization_sha256'],campaign_budget.digest(f.auth))
        self.assertEqual(read(f.root/'end.json')['estimate_through_last_sample']['metered_hosts'],13)

    def test_policy_limits_and_one_hour_regional_pricing(self):
        for update in (dict(nodes=30),dict(stop_seconds=3301),dict(stop_seconds=True),dict(stop_fen=88604),
                       dict(minimum_remaining_s=599),dict(extra=1),dict(budget_fen=90103.0)):
            self.assertFalse(policy.valid(self.limits|update))
        f = self.f
        first = self.bind()[0]
        for update in (dict(lifetime_hours=2),dict(hourly_quote_cny=1.86),
                       dict(shared_bandwidth=first['shared_bandwidth']|dict(traffic_budget_cny=10)),
                       dict(system_disk_gib=20),dict(maximum_instances=10)):
            with self.subTest(update=update),self.assertRaises(ValueError):
                cloud.validate_plan(first|update)
        cloud.save(f.paths[0],first|dict(internet_max_bandwidth_out=500))
        with self.assertRaisesRegex(ValueError,'bandwidth'):
            monitored.validate(f.bench,f.auth)
        with self.assertRaises(ValueError):
            self.authorization(prior_setup_fen=100)
        self.assertFalse(policy.valid(dict(self.limits, nodes=4)))
        self.assertTrue(policy.valid(policy.policy(50,35000,33500,2400)))

    def test_previous_meter_and_cleanup_proof(self):
        def evidence(name,value):
            path = self.path.parent/'previous'/name
            cloud.save(path,value)
            return dict(path=str(path),sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        meter = dict(estimated_fen=62744,prior_setup_fen=61000,compute_fen=655,
                     traffic_fen=1089,includes_private=True)
        regions = [dict(region=r,remaining={},additional_since_preflight={},closed=True,ok=True,
                        instances=n,disks=n,disks_all_id_checked=True)
                   for r,n in zip(cloud.REGIONAL_TRAFFIC_CNY,(7,6,6,6,6))]
        proof = dict(meter=evidence('state/monitored-run/end.json',dict(estimate_through_last_sample=meter)),
                     cleanup=evidence('verified-cleanup.json',dict(ok=True,regions=regions)))
        self.bind(prior_setup_fen=63000,proof=proof)
        with self.assertRaisesRegex(ValueError,'undercounts'):
            self.authorization(prior_setup_fen=62743,proof=proof)
        with self.assertRaisesRegex(ValueError,'remaining budget'):
            # The authorization alone cannot price setup. Fleet checks do.
            policy.check_fleet(self.plan,self.authorization(prior_setup_fen=86100,proof=proof,trial_fen=2099),
                               self.f.plans,640,86300)
        regions[0]['remaining']={'eips':1}
        new = evidence('verified-cleanup.json',dict(ok=True,regions=regions))
        with self.assertRaisesRegex(ValueError,'digest'):
            monitored.validate(self.f.bench,self.f.auth)
        with self.assertRaisesRegex(ValueError,'released'):
            self.authorization(prior_setup_fen=63000,proof=dict(proof,cleanup=new))

    def test_budget_time_lease_equality_and_replay(self):
        auth = self.authorization()
        sample = dict(sequence=9,elapsed_ms=120_000,estimated_fen=2000)
        yes = policy.admission(auth,sample,746)
        self.assertTrue(yes['admitted'])
        for update,remaining in [(dict(estimated_fen=86300),746),(dict(elapsed_ms=3105000),746),({},745)]:
            self.assertFalse(policy.admission(auth,sample|update,remaining)['admitted'])
        state = dict(identity=dict(trial_budget=policy.binding(auth)),
                     rows=[dict(status='completed',result={},admission=yes)])
        self.assertEqual(policy.verify_admissions(self.plan,state),self.limits)
        for change in (dict(available_fen=1),dict(admitted=False),dict(projected_fen=300)):
            with patch.dict(yes,change), self.assertRaisesRegex(ValueError,'changed'):
                policy.verify_admissions(self.plan,state)
        with self.assertRaises(ValueError):
            policy.admission(auth,sample,float('inf'))
        with self.assertRaises(ValueError):
            policy.admission(auth,sample|dict(sequence=False),746)

    def test_worker_checks_fresh_sample_before_each_trial(self):
        import threading
        import time
        from types import SimpleNamespace
        f = self.f
        self.bind()
        start = time.monotonic(), time.time()
        samples = [dict(sequence=1,elapsed_ms=10000,estimated_fen=101),
                   dict(sequence=2,elapsed_ms=13000,estimated_fen=86301)]
        def sweep(name, log_sample_hosts):
            gate = f.bench.trial_admission
            self.assertEqual(gate.binding, policy.binding(f.auth))
            self.assertTrue(gate(self.plan['trials'][0], 2200)['admitted'])
            self.assertFalse(gate(self.plan['trials'][1], 2100)['admitted'])
            return dict(status='stopped')
        f.bench.remote = sweep
        with patch.object(monitored.os,'setsid'), patch.object(monitored.threading,'Thread'), \
                patch.object(monitored,'refinement_sample',side_effect=samples) as polls:
            monitored._worker('dummy',{},f.auth,start,SimpleNamespace(value=start[0]),
                              threading.Event(),threading.Event(),threading.Event(),
                              monitored._binding(f.bench,f.plans))
        self.assertEqual(polls.call_count,2)
        self.assertEqual(polls.call_args.args[2:], (0,31,self.limits))
        self.assertEqual(read(f.root/'outcome.json')['status'],'stopped')

    def test_stop_between_cells_retains_completed_trial(self):
        auth = self.authorization()
        polls = iter([dict(sequence=2,elapsed_ms=10000,estimated_fen=2500),
                      dict(sequence=5,elapsed_ms=150000,estimated_fen=86800)])
        def gate(row,lease):
            return policy.admission(auth,next(polls),lease)
        gate.binding = policy.binding(auth)
        backend = Mock(spec=['acquire','publish','remaining','release','run'])
        backend.remaining.return_value = 2500
        backend.release.return_value = {'closed':True}
        backend.run.return_value = dict(status='completed',cohort=dict(scheduled=1050000,admitted=1050000,
            completed=1050000,window=dict(unique_completion_tps=35000,completion_count=1050000)))
        with patch('sweep_results.check_controls'),patch('campaign_plot.render',return_value={}):
            state = campaign_execute.execute(self.plan,{},self.f.root/'run',validate=lambda *_:{},
                 backend_factory=lambda *_:backend,minimum_remaining_s=640,trial_admission=gate)
        self.assertEqual(len(state['rows']),12)
        self.assertEqual(state['rows'][0]['status'],'completed',state.get('error'))
        self.assertTrue(all(r['status']=='not_run' for r in state['rows'][1:]))
        self.assertIn('insufficient remaining monitored budget',state['rows'][1]['error'])
        backend.run.assert_called_once()
        backend.release.assert_called_once_with(31)
        policy.verify_admissions(self.plan,state)
        state['rows'][1]['status'] = 'completed'
        with self.assertRaisesRegex(ValueError,'refused'):
            policy.verify_admissions(self.plan,state)

    def test_refusal_never_dispatches_and_releases(self):
        auth = self.authorization()
        def gate(row,lease):
            return policy.admission(auth,dict(sequence=2,elapsed_ms=32000,estimated_fen=86800),lease)
        gate.binding = policy.binding(auth)
        backend = Mock()
        backend.remaining.return_value = 2500
        backend.release.return_value = {'closed':True}
        with patch('campaign_plot.render',return_value={}):
            state = campaign_execute.execute(self.plan,{},self.f.root/'cells',validate=lambda *_:{},
                 backend_factory=lambda *_:backend,minimum_remaining_s=640,trial_admission=gate)
        self.assertEqual(len(state['rows']),12)
        self.assertTrue(all(r['status']=='not_run' for r in state['rows']))
        self.assertIn('insufficient remaining monitored budget',state['rows'][0]['error'])
        backend.run.assert_not_called()
        backend.release.assert_called_once_with(31)
        policy.verify_admissions(self.plan,state)

    def test_custom_shared_refinement_replays_at_each_scale(self):
        for n in (31,50):
            p = copy.deepcopy(self.plan)
            cfg = p['config']
            cfg.update(committees=[n],refinement=dict(max_points=1))
            p['plan_sha256'] = campaign_budget.digest({k:v for k,v in p.items() if k!='plan_sha256'})
            lim = policy.policy(n,75000,73500,2940)
            auth = policy.authorization(p,lim,self.path,**self.kwargs)
            rp = refinement_budget.policy(p,600,lim)
            state = dict(identity=dict(trial_budget=policy.binding(auth),refinement_budget=rp),
                rows=[],refinements={str(n):{'rates':[]}},refinement_admissions={},status='running')
            refinement_budget.verify(p,state)
            rp['stop_fen'] += 1
            with self.assertRaisesRegex(ValueError,'changed'):
                refinement_budget.verify(p,state)

    def test_deadline_stops_partial_fleet_before_more_allocation(self):
        self.bind()
        gate,meter = self.f.simulate([],TimeoutError,'deadline',elapsed=3210)
        gate.set.assert_not_called()
        meter.poll.assert_not_called()
        self.assertEqual(read(self.f.root/'stop.json')['limit'],'stop_seconds')


class HeartbeatTimeout(unittest.TestCase):
    def test_active_soft_timeout_and_bounded_gap(self):
        for nodes,seen,joining,expected in [(31,13,False,(5,6)),(31,13,True,(2,17)),
              (31,31,False,(2,5)),(50,20,False,(2,2.5)),(50,50,False,(2,5))]:
            self.assertEqual(monitored._heartbeat_limits(nodes,seen,joining),expected)

    def test_lost_heartbeat_reports_pending_host_and_never_reuses_session(self):
        f = pipes.TrafficWatchTest()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.scripts[1] = 'import time; time.sleep(20)'
        with f.watch(startup_s=.6) as watch:
            with self.assertRaisesRegex(TimeoutError,'pending replicas'):
                watch.poll()
            self.assertEqual(watch.timeout_detail,dict(sequence=1,pending_replicas=[1]))
            with self.assertRaisesRegex(RuntimeError,'inactive'):
                watch.poll()


if __name__ == '__main__':
    unittest.main()

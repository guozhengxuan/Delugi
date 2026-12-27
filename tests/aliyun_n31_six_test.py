"""Offline checks for the six-cell 31-host continuation and its separate ledger."""
from unittest.mock import patch
import unittest

import fabric_n50_monitor_test as fixtures
import aliyun_reconcile_test as histories
import alibaba_deployment as cloud
import aliyun_reconcile as bills
import campaign_budget
from bench import config, monitored
import run_sweep
import spec_provenance


class SixTrialBudget(unittest.TestCase):
    def setUp(self):
        h = self.history = histories.Reconcile()
        self.addCleanup(h.doCleanups)
        h.setUp()
        data = h.record()
        f = self.fleet = fixtures.FiftyHostMonitorTest()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.switch_to_31()
        f.settings.data.update(timeouts=dict(minimum_remaining_s=600),
                               resources=dict(cpus=list(range(8)), memory_bytes=32 * 2**30))
        params = config.read(histories.ROOT/'benchmark/parameters.monitored-n31-8vcpu.example.json')
        protocols = ['raptr', 'simpleit-mempool', 'commit-moonshot', 'autobahn']
        cells = [dict(protocol=p, rate=35000) for p in protocols]
        cells.extend(dict(protocol=p, rate=50000) for p in protocols[1:3])
        params['bench'].update(protocols=protocols, rate=[35000, 50000], schedule=cells)
        options = params['node']['protocol_options']
        options['simpleit-mempool'].update(threshold_signatures=True, threshold_lanes_only=True,
                                           author_collected=True)
        options['autobahn']['use_fast_path'] = False
        options['commit-moonshot'].update(dissemination='shared', forward_interval_ms=50)
        spec = dict(wire_profile=spec_provenance.RECOVERY_WIRE_PROFILE, files=[])
        with patch.object(spec_provenance, 'validate_spec', return_value=(None, b'test', spec, None, [])):
            f.bench.plan = run_sweep.plan_for(params)
        f.auth.update(plan_sha256=f.bench.plan['plan_sha256'], budget_fen=50000,
                      monitored_budget=dict(stop_fen=48500, stop_seconds=3300),
                      prior_setup_fen=data['opening_fen'], prior_teardown_sha256=data['prior_teardown_sha256'],
                      replacement_authorization=True, reconciliation=bills.write(h.root/'prior.json', data))
        digest = campaign_budget.digest(f.auth)
        book = self.book = campaign_budget.Ledger(f.root.parent/'six'/'ledger.json')
        book.initialize(50000, digest)
        for plan, path in zip(f.plans, f.paths):
            plan.update(instance_type='ecs.g9i.2xlarge', budget_cny=39,
                        monitored_budget=f.auth['monitored_budget'],
                        campaign_budget=dict(path=str(book.path), authorization_sha256=digest))
            plan['shared_bandwidth']['traffic_budget_cny'] = 61
            cloud.save(path, plan)

    def test_new_limit_binds_only_this_schedule_and_fresh_ledger(self):
        f = self.fleet
        plans = monitored.validate(f.bench, f.auth)
        self.assertEqual([cloud.reservation_fen(p) for p in plans], [10000]*5)
        cfg = f.bench.plan['config']
        cells = cfg['schedule']
        for change in [
            dict(schedule=[]), dict(schedule=cells[:-1] + cells[-2:-1]),
            dict(schedule=cells[::-1]), dict(schedule=cells[:5] + [dict(protocol='raptr', rate=50000)]),
            dict(schedule=[dict(cells[0], rate=20000)] + cells[1:]), dict(repeats=2),
            dict(host_vcpus=4), dict(useful_transaction_bytes=250),
            dict(duration=dict(cfg['duration'], warmup_s=0)),
            dict(network=dict(cfg['network'], validator_egress_mbps=500)),
        ]:
            with self.subTest(change=change), patch.dict(cfg, change), self.assertRaisesRegex(ValueError, 'six-trial'):
                monitored.validate(f.bench, f.auth)
        for change in [dict(monitored_budget=cloud.N31_EXTENDED_POLICY), dict(budget_fen=35000),
                       dict(prior_setup_fen=1334), dict(replacement_authorization=False)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                monitored.validate(f.bench, dict(f.auth, **change))
        self.book.reserve('previous', 10000, 'f'*64)
        with self.assertRaisesRegex(ValueError, 'fresh'):
            monitored.validate(f.bench, f.auth)

    def test_policy_and_regional_prices_do_not_leak_to_other_fleets(self):
        policy = cloud.N31_SIX_POLICY
        self.assertFalse(cloud.pooled_policy(policy, 50))
        self.assertFalse(cloud.pooled_policy(policy, 4))
        monitored.check(policy, 3299, dict(estimated_fen=48499))
        with self.assertRaises(TimeoutError):
            monitored.check(policy, 3300)
        for old in [cloud.N31_EXTENDED_POLICY, cloud.N50_POLICY]:
            with self.assertRaisesRegex(RuntimeError, 'combined'):
                monitored.check(old, 200, dict(estimated_fen=33500))
        plan = self.fleet.plans[0]
        for change in [dict(instance_type='ecs.g9i.xlarge'), dict(internet_max_bandwidth_out=500),
                       dict(monitored_budget=cloud.N31_EXTENDED_POLICY), dict(budget_cny=40),
                       dict(shared_bandwidth=dict(plan['shared_bandwidth'], traffic_budget_cny=62))]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                cloud.validate_plan(dict(plan, **change))

    def test_posted_carry_trips_live_meter_and_cancels_expansion(self):
        f = self.fleet
        # 47250 fen transfer + 310 compute reaches the stop only with the 1335 carry.
        gate, meter = f.simulate([f.row(1, 7, 135*fixtures.GB)], RuntimeError, 'combined')
        gate.set.assert_not_called()
        meter.extend.assert_not_called()
        self.assertEqual(config.read(f.root/'stop.json')['limit'], 'stop_fen')

    def test_completed_six_cell_history_preserves_its_own_seal(self):
        f, h = self.fleet, self.history
        directory = self.book.path.parent
        cloud.save(directory/'authorization.json', f.auth)
        cloud.save(directory/'verified-cleanup.json', config.read(h.full/'verified-cleanup.json'))
        for index, (region, size) in enumerate(h.regions.items()):
            self.book.reserve(region, 10000, 'f'*64)
            self.book.dispatch(region)
            self.book.launched(region, [f'i-sixfixture{index}{i}' for i in range(size)])
        _, history = bills._closed_fleet(directory, 31, set(), {})
        self.assertEqual(history['budget_fen'], 50000)
        cloud.save(directory/'authorization.json', dict(f.auth, monitored_budget=cloud.N31_EXTENDED_POLICY))
        with self.assertRaisesRegex(ValueError, 'authorization'):
            bills._closed_fleet(directory, 31, set(), {})

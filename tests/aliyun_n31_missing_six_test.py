"""Offline replay and stop checks for the one 31-node missing-six workload."""
from unittest.mock import patch
import unittest

import fabric_n50_monitor_test as fixtures
import aliyun_reconcile_test as histories
import alibaba_deployment as cloud
import aliyun_reconcile as bills
import campaign_budget
from bench import config, monitored
import run_sweep


class MissingSix(unittest.TestCase):
    def setUp(self):
        # Replay synthetic sealed ledgers. Only the private receipt digest
        # differs from the production gate.
        h = self.history = histories.Reconcile()
        self.addCleanup(h.doCleanups)
        h.setUp()
        amounts, transfer, groups = [], [], []
        carry = 500
        for i in range(13):
            name = 'n31-six' if i == 12 else f'prior{i}'
            directory = h.root/f'fixture{i}'
            groups.append((name, directory))
            full = i >= 2
            h.history(directory, full)
            cleanup = directory/'verified-cleanup.json'
            cloud.save(cleanup, dict(config.read(cleanup), at=f'2026-12-{i+1:02}T00:00:00Z'))
            amounts.append(dict(group=name, count=31 if full else 7, cny='335.58' if i==12 else '1'))
            if full:
                transfer.extend(dict(fleet=name, region=r, bill_cny='1') for r in h.regions)
                # Re-seal the synthetic cumulative carry for this fixture.
                auth = directory/'authorization.json'
                values = dict(config.read(auth), prior_setup_fen=carry)
                cloud.save(auth, values)
                ledger = directory/'ledger.json'
                saved = config.read(ledger)
                del saved['state_sha256']
                saved.update(authorization_sha256=campaign_budget.digest(values))
                cloud.save(ledger, dict(saved, state_sha256=campaign_budget.digest(saved)))
                amount = 4452 if i == 12 else 3800
                cloud.save(directory/'state/monitored-run/end.json', dict(
                    estimate_through_last_sample=dict(prior_setup_fen=carry, compute_fen=1000,
                        traffic_fen=amount-1000, estimated_fen=carry+amount)))
                carry += amount
        cloud.save(h.root/'all-ecs.json', amounts)
        cloud.save(h.root/'cdt-groups.json', transfer)
        stamp = '2026-12-26T07:00:00Z'
        cloud.save(h.root/'overview.json', dict(checked_utc=stamp, rows=[
            dict(Currency='CNY', ProductCode=k, PretaxGrossAmount=v, PretaxAmount=v, RoundDownDiscount=0)
            for k,v in dict(ecs='347.58',cdt=55,eip=0,cbwp=0).items()]))
        self.coverage = dict(checked_utc=stamp, ecs_hosts=513, packages_n31=176,
                             total_packages=176, missing_by_group={})
        cloud.save(h.root/'coverage.json', self.coverage)
        self.record = bills.reconcile(h.root, groups)
        self.assertEqual(self.record['opening_fen'], 40258)
        self.assertEqual(self.record['previous_estimate_fen'], 42952)
        prior = self.record['prior_teardown_sha256']
        self.enterContext(patch.object(bills, 'MISSING_SIX_PRIOR_TEARDOWN', prior))
        f = self.fleet = fixtures.FiftyHostMonitorTest()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.plans.sort(key=lambda p:p['region'] != 'eu-central-1')
        f.switch_to_31()
        f.settings.data.update(timeouts=dict(minimum_remaining_s=600),
                               resources=dict(cpus=list(range(8)), memory_bytes=32 * 2**30))
        params = config.read(histories.ROOT/'benchmark/parameters.n31-missing-six.example.json')
        f.bench.plan = run_sweep.plan_for(params)
        f.auth.update(plan_sha256=f.bench.plan['plan_sha256'], budget_fen=60000,
                      monitored_budget=dict(stop_fen=58500, stop_seconds=3300),
                      prior_setup_fen=40258, prior_teardown_sha256=prior, replacement_authorization=True,
                      reconciliation=bills.write(h.root/'previous.json', self.record))
        digest = campaign_budget.digest(f.auth)
        self.book = campaign_budget.Ledger(f.root.parent/'continuation'/'ledger.json')
        self.book.initialize(60000, digest)
        for plan, path in zip(f.plans, f.paths):
            plan.update(instance_type='ecs.g9i.2xlarge', budget_cny=39,
                        monitored_budget=f.auth['monitored_budget'],
                        campaign_budget=dict(path=str(self.book.path), authorization_sha256=digest))
            plan['shared_bandwidth']['traffic_budget_cny'] = 81
            cloud.save(path, plan)

    def test_bound_approval_and_plan(self):
        f = self.fleet
        plans = monitored.validate(f.bench, f.auth)
        self.assertEqual([cloud.reservation_fen(p) for p in plans], [12000]*5)
        with patch.dict(f.bench.plan['config'], seed=2), self.assertRaisesRegex(ValueError, 'exact reviewed'):
            monitored.validate(f.bench, f.auth)
        with patch.dict(f.bench.plan, trials=f.bench.plan['trials'][::-1]), self.assertRaises(ValueError):
            monitored.validate(f.bench, f.auth)
        for change in [dict(prior_setup_fen=40257), dict(replacement_authorization=False),
                       dict(budget_fen=50000), dict(monitored_budget=cloud.N31_SIX_POLICY),
                       dict(prior_teardown_sha256='a'*64), dict(plan_sha256='0'*64)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                monitored.validate(f.bench, dict(f.auth, **change))
        with patch.dict(f.settings.data['timeouts'],minimum_remaining_s=599), self.assertRaises(ValueError):
            monitored.validate(f.bench, f.auth)
        self.book.reserve('held', 12000, 'a'*64)
        with self.assertRaisesRegex(ValueError, 'fresh'):
            monitored.validate(f.bench, f.auth)

    def test_unposted_or_stale_records_reject(self):
        for change in [dict(opening_fen=40259),dict(previous_estimate_fen=31319),
                       dict(entries=self.record['entries'][:-1]),dict(prior_teardown_sha256='f'*64)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                bills.check_missing_six_opening(dict(self.record, **change))
        for change in [dict(ecs_hosts=512), dict(packages_n31=175), dict(total_packages=177),
                       dict(checked_utc='old'), dict(missing_by_group={'n31-six':1})]:
            cloud.save(self.history.root/'coverage.json', dict(self.coverage, **change))
            with self.subTest(change=change), self.assertRaisesRegex(ValueError,'coverage'):
                monitored.validate(self.fleet.bench, self.fleet.auth)

    def test_placement_and_region_limits(self):
        for n in (4,50):
            self.assertFalse(cloud.pooled_policy(cloud.N31_MISSING_SIX_POLICY, n))
        plan = self.fleet.plans[0]
        for change in [dict(region='eu-west-1'), dict(maximum_instances=6),
                       dict(internet_max_bandwidth_out=500), dict(lifetime_hours=2),
                       dict(instance_type='ecs.g9i.xlarge'), dict(budget_cny=40),
                       dict(shared_bandwidth=dict(plan['shared_bandwidth'], traffic_budget_cny=61)),
                       dict(monitored_budget=cloud.N31_SIX_POLICY)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                cloud.validate_plan(dict(plan, **change))

    def test_combined_stop_and_deadline_cancel_before_expansion(self):
        policy = cloud.N31_MISSING_SIX_POLICY
        monitored.check(policy, 3299, dict(estimated_fen=58499))
        with self.assertRaises(TimeoutError):
            monitored.check(policy, 3300)
        with self.assertRaises(RuntimeError):
            monitored.check(policy, 50, dict(estimated_fen=58500))
        f = self.fleet
        gate, meter = f.simulate([f.row(1,7,52*fixtures.GB)], RuntimeError, 'combined')
        gate.set.assert_not_called()
        meter.extend.assert_not_called()

    def test_historical_receipt_keeps_its_own_seal(self):
        root = self.book.path.parent
        cloud.save(root/'authorization.json',self.fleet.auth)
        cloud.save(root/'verified-cleanup.json',config.read(self.history.full/'verified-cleanup.json'))
        for index,(region,size) in enumerate(self.history.regions.items()):
            self.book.reserve(region,12000,'e'*64)
            self.book.dispatch(region)
            self.book.launched(region,[f'i-missing{index}{j}' for j in range(size)])
        _, auth = bills._closed_fleet(root,31,set(),{})
        self.assertEqual(auth['budget_fen'],60000)
        cloud.save(root/'authorization.json',dict(auth,plan_sha256='c'*64))
        with self.assertRaisesRegex(ValueError,'historical missing-six'):
            bills._closed_fleet(root,31,set(),{})

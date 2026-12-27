"""Offline authorization checks for the 31-host Raptr and Autobahn rerun."""
import hashlib
from unittest.mock import patch
import unittest

import aliyun_n31_missing_six_test as previous
import alibaba_deployment as cloud
import aliyun_reconcile as bills
import campaign_budget
from bench import config, monitored
import run_sweep


class PairRetry(unittest.TestCase):
    def setUp(self):
        # Seal synthetic fleet 14 against its own unmodified 13-fleet record.
        old = previous.MissingSix()
        self.addCleanup(old.doCleanups)
        old.setUp()
        h, f = old.history, old.fleet
        self.fleet = f
        self.last = last = h.root/'fill'
        # Match the historical opening and include the unrelated ECS group
        # in the provider cross-check only.
        amounts = config.read(h.root/'all-ecs.json')
        amounts[-1]['cny'] = '325.21'
        cloud.save(h.root/'all-ecs.json', amounts)
        overview = config.read(h.root/'overview.json')
        overview['rows'][0].update(PretaxGrossAmount='337.21', PretaxAmount='337.21')
        cloud.save(h.root/'overview.json', overview)
        prior = [(e['group'], e['private']) for e in old.record['inputs']['fleets']]
        prefix = bills.reconcile(h.root, prior)
        f.auth.update(prior_setup_fen=39221, reconciliation=bills.write(h.root/'base.json', prefix))
        book = campaign_budget.Ledger(last/'ledger.json')
        book.initialize(60000, campaign_budget.digest(f.auth))
        cloud.save(last/'authorization.json', f.auth)
        cloud.save(last/'verified-cleanup.json', config.read(h.full/'verified-cleanup.json'))
        self.transfers = []
        for index, (region, size) in enumerate(h.regions.items()):
            book.reserve(region, 12000, 'e'*64)
            book.dispatch(region)
            book.launched(region, [f'i-fill{index}{j}' for j in range(size)])
            packages = [dict(id=f'package{index}{i}') for i in range((size+1)//2)]
            cloud.save(last/f'state/monitored-run/testbeds/31/lease/lease-{index}.json',
                       dict(closed=True, plan=dict(region=region), shared_network=dict(groups=packages)))
            for j, package in enumerate(packages):
                self.transfers.append(dict(region=region, unit='秒', period=3600, charge=10 if j==0 else 0,
                    identifier_sha256=hashlib.sha256(package['id'].encode()).hexdigest()))
        cloud.save(last/'state/monitored-run/end.json', dict(estimate_through_last_sample=dict(
            prior_setup_fen=39221, compute_fen=6110, traffic_fen=4328, estimated_fen=49659)))

        # New provider statement at exactly the minimum headroom boundary.
        self.statement = stmt = h.root/'updated'
        cloud.save(stmt/'all-ecs.json', config.read(h.root/'all-ecs.json') + [
            dict(group='excluded', count=158, cny='0'), dict(group='n31-fill', count=31, cny='56.79')])
        cloud.save(stmt/'cdt-groups.json', config.read(h.root/'cdt-groups.json') + [
            dict(fleet='n31-fill', region=r, bill_cny='10') for r in h.regions])
        stamp = '2026-12-26T11:00:00Z'
        cloud.save(stmt/'overview.json', dict(checked_utc=stamp, rows=[
            dict(Currency='CNY', ProductCode=k, PretaxGrossAmount=v, PretaxAmount=v, RoundDownDiscount=0)
            for k,v in dict(ecs='394', cdt=105, eip=0, cbwp=0).items()]))
        self.coverage = dict(checked_utc=stamp, ecs_hosts=544, packages_n31=192,
                             total_packages=192, missing_by_group={})
        cloud.save(stmt/'coverage.json', self.coverage)
        self.groups = prior + [('n31-fill', last)]
        totals = dict(ecs='394', cdt=105, eip=0, cbwp=0)
        cloud.save(stmt/'snapshot-status.json', dict(balanced=True, stable=True, detail=totals, overview=totals))
        cloud.save(stmt/'latest-transfer.json', self.transfers)
        cloud.save(stmt/'daily.json', dict(ecs=dict(rows=31, amount_cny='56.79'), cdt=dict(rows=16, amount_cny='50')))
        teardown = campaign_budget.digest([e['cleanup_sha256'] for e in prefix['entries']] +
                                         [hashlib.sha256((last/'verified-cleanup.json').read_bytes()).hexdigest()])
        self.enterContext(patch.object(bills, 'PAIR_PRIOR_TEARDOWN', teardown))
        self.record = bills.reconcile_pair(stmt, self.groups, ['excluded'])
        self.assertEqual(self.record['opening_fen'], 49900)
        self.assertEqual(self.record['previous_estimate_fen'], 49659)
        self.assertTrue(self.record['pair_carry']['complete'])

        params = config.read(config.ROOT/'benchmark/parameters.n31-missing-six.example.json')
        protocols = ['raptr', 'autobahn']
        params['bench'].update(protocols=protocols, rate=[50000],
                               schedule=[dict(protocol=p, rate=50000) for p in protocols])
        params['node']['protocol_options'] = {p:params['node']['protocol_options'][p] for p in protocols}
        self.old_plan = f.bench.plan
        self.old_auth = f.auth.copy()
        f.bench.plan = run_sweep.plan_for(params)
        self.assertEqual(f.bench.plan['plan_sha256'], bills.PAIR_PLAN_SHA256)
        f.auth.update(plan_sha256=bills.PAIR_PLAN_SHA256, prior_setup_fen=49900,
                      prior_teardown_sha256=teardown, reconciliation=bills.write(stmt/'prior.json', self.record))
        digest = campaign_budget.digest(f.auth)
        self.book = campaign_budget.Ledger(last.parent/'retry'/'ledger.json')
        self.book.initialize(60000, digest)
        for plan, path in zip(f.plans, f.paths):
            plan.update(campaign_budget=dict(path=str(self.book.path), authorization_sha256=digest))
            cloud.save(path, plan)

    def test_pair_is_ordered_and_one_shot(self):
        f = self.fleet
        self.assertEqual(len(monitored.validate(f.bench, f.auth)), 5)
        for key, value in [('seed', 2), ('repeats', 2), ('schedule', [])]:
            with patch.dict(f.bench.plan['config'], {key:value}), self.assertRaisesRegex(ValueError, 'exact reviewed'):
                monitored.validate(f.bench, f.auth)
        with patch.dict(f.bench.plan, trials=f.bench.plan['trials'][::-1]), self.assertRaises(ValueError):
            monitored.validate(f.bench, f.auth)
        self.book.reserve('held', 12000, 'e'*64)
        with self.assertRaisesRegex(ValueError, 'fresh'):
            monitored.validate(f.bench, f.auth)

    def test_cross_plan_replay_and_stale_authorization_fail(self):
        f = self.fleet
        with self.assertRaisesRegex(ValueError, '14-fleet'):
            monitored.validate(f.bench, self.old_auth)
        with patch.object(f.bench, 'plan', self.old_plan), self.assertRaisesRegex(ValueError, '13-fleet'):
            monitored.validate(f.bench, f.auth)
        for change in (dict(prior_setup_fen=49899), dict(replacement_authorization=False),
                       dict(prior_teardown_sha256='0'*64), dict(budget_fen=60001)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                monitored.validate(f.bench, dict(f.auth, **change))
        with patch.dict(f.settings.data['timeouts'], minimum_remaining_s=599), self.assertRaises(ValueError):
            monitored.validate(f.bench, f.auth)

    def test_bad_history_or_incomplete_coverage_fails(self):
        for change in (dict(previous_estimate_fen=42952), dict(entries=self.record['entries'][:-1]),
                       dict(opening_fen=49901), dict(prior_teardown_sha256='0'*64)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                bills.check_pair_opening(dict(self.record, **change))
        for change in (dict(ecs_hosts=543), dict(packages_n31=191), dict(total_packages=193),
                       dict(checked_utc='stale'), dict(missing_by_group={'n31-fill':1})):
            cloud.save(self.statement/'coverage.json', dict(self.coverage, **change))
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'coverage'):
                monitored.validate(self.fleet.bench, self.fleet.auth)

    def test_fully_unposted_and_partial_latest_bill_retain_meter_exactly_once(self):
        stmt = self.statement
        prior = config.read(stmt/'all-ecs.json')[:-1]
        cdt = config.read(stmt/'cdt-groups.json')[:-5]
        for count, amount, gross, posted in [(0, '0', '337.21', 0), (15, '25.05', '362.26', 2505),
                                            (31, '105', '442.21', 10500)]:
            with self.subTest(count=count):
                latest = [dict(group='n31-fill', count=count, cny=amount)] if count else []
                cloud.save(stmt/'all-ecs.json', prior + latest)
                cloud.save(stmt/'cdt-groups.json', cdt)
                cloud.save(stmt/'daily.json', dict(ecs=dict(rows=count, amount_cny=amount),
                                                   cdt=dict(rows=0, amount_cny='0')))
                cloud.save(stmt/'latest-transfer.json', [])
                cloud.save(stmt/'coverage.json', dict(self.coverage, ecs_hosts=513+count,
                           packages_n31=176, missing_by_group={'n31-fill':16}))
                totals = dict(ecs=gross, cdt=55, eip=0, cbwp=0)
                cloud.save(stmt/'snapshot-status.json', dict(balanced=True, stable=True, detail=totals, overview=totals))
                cloud.save(stmt/'overview.json', dict(checked_utc=self.coverage['checked_utc'], rows=[
                    dict(Currency='CNY', ProductCode=k, PretaxGrossAmount=v, PretaxAmount=v, RoundDownDiscount=0)
                    for k,v in totals.items()]))
                new = bills.reconcile_pair(stmt, self.groups, ['excluded'])
                charged = max(10438, posted)
                self.assertEqual(new['opening_fen'], 39221 + charged)
                self.assertEqual(new['pair_carry'], dict(complete=False, posted_fen=posted,
                                 charged_fen=charged, reserved_fen=charged-posted))
                bills.check_pair_opening(new)
                self.assertEqual(bills.verify(bills.write(stmt/f'record-{count}.json', new)), new)
                with self.assertRaises(ValueError):
                    bills.reconcile(stmt, self.groups, ['excluded'])

    def test_missing_hour_or_changed_package_cannot_complete_billing(self):
        stmt = self.statement
        for change in (dict(unit='hours'), dict(period=3601), dict(identifier_sha256='a'*64), dict(charge=25)):
            cloud.save(stmt/'latest-transfer.json', [dict(self.transfers[0], **change), *self.transfers[1:]])
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'coverage'):
                bills.reconcile_pair(stmt, self.groups, ['excluded'])
        cloud.save(stmt/'latest-transfer.json', [dict(self.transfers[0], period='3599'), *self.transfers[1:]])
        partial = bills.reconcile_pair(stmt, self.groups, ['excluded'])
        self.assertFalse(partial['pair_carry']['complete'])
        self.assertEqual(partial['opening_fen'], 49900)
        with self.assertRaises(ValueError):
            monitored.validate(self.fleet.bench, self.fleet.auth)

    def test_future_reconciliation_preserves_the_pair_seal(self):
        root = self.book.path.parent
        cloud.save(root/'authorization.json', self.fleet.auth)
        cloud.save(root/'verified-cleanup.json', config.read(self.last/'verified-cleanup.json'))
        for i, plan in enumerate(self.fleet.plans):
            self.book.reserve(plan['region'], 12000, 'b'*64)
            self.book.dispatch(plan['region'])
            self.book.launched(plan['region'], [f'i-pair{i}{j}' for j in range(plan['maximum_instances'])])
        _, auth = bills._closed_fleet(root, 31, set(), {})
        self.assertEqual(auth, self.fleet.auth)
        cloud.save(root/'authorization.json', dict(auth, prior_teardown_sha256=bills.MISSING_SIX_PRIOR_TEARDOWN))
        with self.assertRaisesRegex(ValueError, 'historical pair'):
            bills._closed_fleet(root, 31, set(), {})

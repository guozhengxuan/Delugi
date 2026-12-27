"""Provisional posted-charge carry and 55-minute Fabric preflight with fake bills."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'benchmark')]
import alibaba_deployment as cloud
import aliyun_reconcile as bills
from bench import config, monitored
import campaign_budget
import fabfile
import run_sweep
import shared_deployment_test as deployment
import spec_provenance


class Reconcile(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.full = self.root/'complete'
        self.partial = self.root/'partial'
        self.regions = dict.fromkeys(cloud.REGIONAL_TRAFFIC_CNY, 6)
        self.regions['eu-central-1'] = 7
        self.history(self.partial, False)
        self.history(self.full, True)
        self.fleets = [('partial', self.partial), ('complete', self.full)]
        cloud.save(self.root/'all-ecs.json', [
            dict(group='excluded', count=50, cny='30.000'),
            dict(group='partial', count=7, cny='0.001'),
            dict(group='complete', count=31, cny='13.332')])
        cloud.save(self.root/'cdt-groups.json', [
            dict(fleet='complete', region=region, bill_cny='0.003') for region in self.regions])
        rows = [dict(Currency='CNY', ProductCode=name, PretaxGrossAmount=gross,
                     PretaxAmount=amount, RoundDownDiscount=discount)
                for name, gross, amount, discount in [('ecs', 43.333, 43.33, .003), ('cdt', .015, .01, .005),
                                                      ('eip', 0, 0, 0), ('cbwp', 0, 0, 0)]]
        cloud.save(self.root/'overview.json', dict(checked_utc='2026-12-25T00:00:00+00:00', rows=rows))

    def history(self, directory, full, previous=None):
        authorization = dict(budget_fen=35000, prior_setup_fen=500 if full else 0)
        if previous:
            authorization.update(prior_setup_fen=previous['opening_fen'],
                                 prior_teardown_sha256=previous['prior_teardown_sha256'],
                                 reconciliation=bills.write(self.root/'previous.json', previous))
        cloud.save(directory/'authorization.json', authorization)
        book = campaign_budget.Ledger(directory/'ledger.json')
        book.initialize(35000, campaign_budget.digest(authorization))
        rows = []
        for region, size in self.regions.items():
            n = size if full or size == 7 else 0
            if n:
                book.reserve(region, 7000, 'f'*64)
                book.dispatch(region)
                book.launched(region, [f'i-{directory.name}{len(rows)}{i}' for i in range(n)])
            rows.append(dict(region=region, instances=n, disks=n, eips=n if full else 0,
                             packages=(n+1)//2 if full else 0, closed=True, remaining={}))
        at = '2026-12-24' if full else '2026-12-23'
        cloud.save(directory/'verified-cleanup.json', dict(at=at+('T06' if previous else 'T00')+':00:00+00:00',
                                                            ok=True, regions=rows))
        if full:
            carry = authorization['prior_setup_fen']
            cloud.save(directory/'state/monitored-run/end.json', dict(estimate_through_last_sample=dict(
                prior_setup_fen=carry, compute_fen=1000, traffic_fen=1200, estimated_fen=carry+2200)))

    def record(self):
        return bills.reconcile(self.root, self.fleets, ['excluded'])

    def test_only_selected_hosts_round_once_without_releasing_reservations(self):
        original = (self.full/'ledger.json').read_bytes()
        data = self.record()
        self.assertEqual(data['previous_estimate_fen'], 2700)
        self.assertEqual(data['opening_fen'], 1335)
        self.assertEqual(data['remaining_fen'], 33665)
        self.assertEqual(data['stop_headroom_fen'], 32165)
        self.assertEqual(data['account_posted_cny'], '43.34')
        self.assertFalse(data['billing_final'])
        path = self.root/'new.json'
        binding = bills.write(path, data)
        self.assertEqual(bills.verify(binding), data)
        with self.assertRaises(FileExistsError):
            bills.write(path, data)
        self.assertEqual(original, (self.full/'ledger.json').read_bytes())
        self.assertEqual(campaign_budget.Ledger(self.full/'ledger.json').snapshot()['reserved_fen'], 35000)
        with self.assertRaisesRegex(ValueError, 'binding'):
            bills.verify(dict(binding, sha256='0'*64))
        cloud.save(path, dict(data, opening_fen=1))
        import hashlib
        with self.assertRaisesRegex(ValueError, 'changed'):
            bills.verify(dict(binding, sha256=hashlib.sha256(path.read_bytes()).hexdigest()))

    def test_eip_charge_must_match_closed_lease_and_account(self):
        import hashlib
        overview = config.read(self.root/'overview.json')
        ip = next(r for r in overview['rows'] if r['ProductCode']=='eip')
        ip.update(PretaxGrossAmount='0.06', PretaxAmount='0.06')
        cloud.save(self.root/'overview.json', overview)
        with self.assertRaises(ValueError):
            self.record()
        root = self.full/'state/monitored-run/testbeds/31/trial'
        root.mkdir(parents=True)
        lease = dict(closed=True, plan=dict(region='ap-northeast-2'),
                     shared_network=dict(groups=[dict(eips=[dict(id='eip-test')])]))
        cloud.save(root/'lease-4.json', lease)
        item = dict(resource_sha256=hashlib.sha256(b'eip-test').hexdigest(), bill_cny='0.06')
        group = dict(fleet='complete', region='ap-northeast-2', items=[item], bill_cny='0.06')
        for altered in ([group,group], [dict(group, region='eu-west-1')], [dict(group, bill_cny='0.03')],
                        [dict(group, items=[dict(item, resource_sha256='f'*64)])]):
            cloud.save(self.root/'eip-groups.json', altered)
            with self.assertRaises(ValueError):
                self.record()
        cloud.save(self.root/'eip-groups.json', [group])
        data = self.record()
        self.assertEqual(data['opening_fen'], 1341)
        self.assertEqual(data['entries'][-1]['eip_cny'], '0.06')
        self.assertEqual(data['account_posted_cny'], '43.40')
        binding = bills.write(self.root/'new.json', data)
        self.assertEqual(bills.verify(binding), data)
        cloud.save(root/'lease-4.json', dict(lease, closed=False))
        with self.assertRaises(ValueError):
            bills.verify(binding)

    def test_missing_repeated_or_misordered_groups(self):
        with self.assertRaises(ValueError):
            bills.reconcile(self.root, self.fleets)
        with self.assertRaises(ValueError):
            bills.reconcile(self.root, self.fleets+self.fleets, ['excluded'])
        self.fleets.reverse()
        with self.assertRaises(ValueError):
            self.record()

    def test_later_reconciliation_checks_the_previously_bound_prefix(self):
        previous = self.record()
        directory = self.root/'later'
        self.history(directory, True, previous)
        self.fleets.append(('later', directory))
        newer = self.root/'newer'
        ecs = config.read(self.root/'all-ecs.json')
        transfer = config.read(self.root/'cdt-groups.json')
        cloud.save(newer/'all-ecs.json', ecs + [dict(group='later', count=31, cny='10')])
        cloud.save(newer/'cdt-groups.json', transfer + [dict(r, fleet='later', bill_cny='0') for r in transfer])
        overview = config.read(self.root/'overview.json')
        overview['rows'][0].update(PretaxGrossAmount=53.333, PretaxAmount=53.33)
        cloud.save(newer/'overview.json', overview)
        new = bills.reconcile(newer, self.fleets, ['excluded'])
        self.assertEqual(new['opening_fen'], 2335)
        self.assertEqual(new['previous_estimate_fen'], 3535)
        cleanup = self.full/'verified-cleanup.json'
        cleanup.write_bytes(cleanup.read_bytes()+b' ')
        with self.assertRaisesRegex(ValueError, 'closed fleet history'):
            bills.reconcile(newer, self.fleets, ['excluded'])

    def test_bill_or_teardown_drift_fails_closed(self):
        binding = bills.write(self.root/'new.json', self.record())
        cases = [('all-ecs.json', lambda rows: rows[2].update(cny='-1')),
                 ('all-ecs.json', lambda rows: rows[2].update(cny='NaN')),
                 ('all-ecs.json', lambda rows: rows[2].update(count=30)),
                 ('overview.json', lambda o: o['rows'][0].update(Currency='USD')),
                 ('overview.json', lambda o: o['rows'][2].update(PretaxGrossAmount=2, PretaxAmount=2)),
                 ('cdt-groups.json', lambda rows: rows.pop()),
                 ('cdt-groups.json', lambda rows: rows.append(rows[0])),
                 ('complete/verified-cleanup.json', lambda c: c['regions'][0].update(remaining={'disks':1})),
                 ('complete/state/monitored-run/end.json', lambda e: e['estimate_through_last_sample'].update(compute_fen=0)),
                 ('complete/ledger.json', lambda l: l.update(ceiling_fen=1))]
        for name, edit in cases:
            with self.subTest(path=name):
                path = self.root/name
                original = path.read_bytes()
                data = config.read(path)
                edit(data)
                cloud.save(path, data)
                with self.assertRaises(ValueError):
                    bills.verify(binding)
                path.write_bytes(original)
        # Even a non-financial change to a bound input invalidates the snapshot.
        path = self.root/'overview.json'
        path.write_bytes(path.read_bytes()+b' ')
        with self.assertRaisesRegex(ValueError, 'changed'):
            bills.verify(binding)

    def test_fabric_import_check_only_and_live_carry_on_synthetic_lease(self):
        self.preview(cpu=False)

    def test_fabric_cpu_pair_uses_reconciled_five_region_controller(self):
        self.preview(cpu=True)

    def preview(self, *, cpu):
        fixture = deployment.SharedController()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        loom = config.read(fixture.loom)
        loom['instances']['regions'] = list(self.regions)
        cloud.save(fixture.loom, loom)
        data = self.record()
        from plan_cpu_pilot import default_profile
        params = default_profile() if cpu else config.read(ROOT/'benchmark/parameters.monitored-n31-eight.example.json')
        spec = dict(wire_profile=spec_provenance.RECOVERY_WIRE_PROFILE, files=[])
        self.enterContext(patch.object(spec_provenance, 'validate_spec', return_value=(None, b'test', spec, None, [])))
        auth = dict(budget_fen=35000, monitored_budget=cloud.N31_EXTENDED_POLICY,
                    plan_sha256=run_sweep.plan_for(params)['plan_sha256'], replacement_authorization=True,
                    prior_setup_fen=data['opening_fen'], prior_teardown_sha256=data['prior_teardown_sha256'],
                    reconciliation=bills.write(self.root/'reconciliation.json', data))
        digest = campaign_budget.digest(auth)
        book = campaign_budget.Ledger(self.root/'fixture-ledger.json')
        book.initialize(35000, digest)
        paths = []
        for region, count in self.regions.items():
            plan = dict(fixture.leases[0].plan, region=region, maximum_instances=count, internet_max_bandwidth_out=1000,
                        hourly_quote_cny=1.8, budget_cny=19, cost_margin_cny=.5,
                        shared_bandwidth=dict(eips_per_package=2, cny_per_gb=cloud.REGIONAL_TRAFFIC_CNY[region],
                                              traffic_budget_cny=51),
                        campaign_budget=dict(path=str(book.path), authorization_sha256=digest),
                        monitored_budget=cloud.N31_EXTENDED_POLICY)
            if cpu:
                plan.update(instance_type='ecs.g9i.2xlarge', hourly_quote_cny=3.5, budget_cny=39)
                plan['shared_bandwidth']['traffic_budget_cny'] = 31
            paths.append(self.root/(region+'.json'))
            cloud.save(paths[-1], plan)
        files = config.initialize(self.root/'campaign', fixture.loom, paths, state_directory=self.root/'private')
        self.assertEqual(config.read(files['parameters']), params)
        with patch.object(monitored, 'supervise', side_effect=AssertionError('no deployment')), \
                patch.object(monitored, 'direct_controller', side_effect=AssertionError('no lookup')), \
                patch.object(fabfile, 'show') as show:
            def preview(approval):
                cloud.save(self.root/'fixture.json', approval)
                fabfile.monitored.body(None, self.root/'fixture.json', files['settings'], files['parameters'], check_only=True)
            preview(auth)
            self.assertEqual(show.call_args.args[0]['prior_setup_fen'], 1335)
            self.assertEqual(show.call_args.args[0]['policy']['stop_seconds'], 3300)
            for key in ('reconciliation', 'prior_setup_fen', 'prior_teardown_sha256'):
                with self.assertRaisesRegex(ValueError, 'reconciliation'):
                    preview({k:v for k,v in auth.items() if k != key})
            with self.assertRaisesRegex(ValueError, 'reconciliation'):
                preview(dict(auth, prior_setup_fen=1334))
            self.assertFalse(Path(files['state_directory']).exists())
            self.assertEqual(book.snapshot()['leases'], {})
        cost = monitored.FleetCost([config.read(p) for p in paths], data['opening_fen'])
        self.assertEqual(cost.status(0)['prior_setup_fen'], 1335)
        # The existing two-minute minimum starts at dispatch on top of the carry.
        self.assertEqual(cost.status(0)['estimated_fen'], 1335 + (362 if cpu else 186))
        with self.assertRaisesRegex(RuntimeError, 'combined'):
            monitored.check(cloud.N31_EXTENDED_POLICY, 0, dict(estimated_fen=1335+32165))

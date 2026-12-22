"""No network or cloud access. A regional fake observes the durable intent log."""
from datetime import datetime, timezone, timedelta
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import alibaba_shared as shared


class FakeLease:
    def __init__(self, path, n=3, size=2):
        self.path = path
        self.plan = dict(region='eu-west-1', maximum_instances=n, internet_charge_type=shared.METER,
                         internet_max_bandwidth_out=1000, shared_bandwidth={'eips_per_package': size})
        self.state = dict(run_id='0123456789abcdef', plan=self.plan,
                          batches=[{'ids': [f'i-{i}' for i in range(n)]}],
                          expires_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat())
        self.eips, self.packages, self.calls = {}, {}, []
        self.lose, self.skip_limit = None, False
        self.tokens = {}
        self.delay = {}

    def _refresh(self, verify=False):
        assert not verify
        rows = []
        for key in reversed(self.state['batches'][0]['ids']):
            attached = next((r for r in self.eips.values() if r.get('InstanceId') == key), None)
            binding = {} if not attached else {k: attached[k] for k in ('IpAddress', 'AllocationId')}
            rows.append(dict(InstanceId=key, Status='Running', EipAddress=binding,
                             PublicIpAddress={'IpAddress': []}))
        return rows

    def restart(self):
        self.state = json.loads(self.path.read_text())
        return shared.Network(self)

    def vpc(self, action, **q):
        self.calls.append((action, q))
        token = q.get('ClientToken')
        if token:
            assert token in self.path.read_text()
            if token in self.tokens:
                previous, reply = self.tokens[token]
                assert previous == (action, q)
                return copy.deepcopy(reply)
        result = self.execute(action, q)
        result['RequestId'] = 'reply-' + str(len(self.calls))
        if token:
            self.tokens[token] = ((action, q), copy.deepcopy(result))
        if self.lose == action:
            self.lose = None
            raise TimeoutError('sensitive SDK details must never escape')
        return copy.deepcopy(result)

    def execute(self, action, q):
        eid = q.get('AllocationId') or q.get('IpInstanceId') or q.get('EipId')
        pid = q.get('BandwidthPackageId')
        if action.startswith('Describe'):
            eip = action == 'DescribeEipAddresses'
            outer, inner = ('EipAddresses', 'EipAddress') if eip else (
                'CommonBandwidthPackages', 'CommonBandwidthPackage')
            wanted = (eid if eip else pid)
            name = q.get('EipName' if eip else 'Name')
            rows = [x for i, x in (self.eips if eip else self.packages).items()
                    if (wanted and i in wanted.split(',')) or (name and x['Name'] == name)]
            if wanted and self.delay.get(wanted, 0) > 0:
                self.delay[wanted] -= 1
                rows = []
            return {outer: {inner: rows}, 'TotalCount': len(rows)}
        if action in ('CreateCommonBandwidthPackage', 'AllocateEipAddress'):
            common = dict(RegionId=self.plan['region'], Name=q['Name'], Description=q['Description'],
                          BusinessStatus='Normal', Status='Available', InternetChargeType=q['InternetChargeType'],
                          ISP=q['ISP'], Bandwidth=str(q['Bandwidth']))
            if action == 'CreateCommonBandwidthPackage':
                assert q['InternetChargeType'] == 'PayByDominantTraffic'
                pid = 'cbwp-%d' % len(self.packages)
                self.packages[pid] = dict(common, BandwidthPackageId=pid, InstanceChargeType='PostPaid',
                                          PublicIpAddresses={'PublicIpAddresse': []})
                return dict(BandwidthPackageId=pid)
            assert q['InternetChargeType'] == 'PayByTraffic' and q['InstanceChargeType'] == 'PostPaid'
            assert q['Bandwidth'] == '1'
            eid, ip = 'eip-%d' % len(self.eips), '47.99.10.%d' % (1 + len(self.eips))
            self.eips[eid] = dict(common, AllocationId=eid, IpAddress=ip, ChargeType='PostPaid')
            return dict(AllocationId=eid, EipAddress=ip)

        row = self.eips.get(eid)
        if pid:
            members = self.packages[pid]['PublicIpAddresses']['PublicIpAddresse']
        if action == 'AssociateEipAddress':
            assert q['InstanceType'] == 'EcsInstance' and row['Status'] == 'Available'
            row.update(InstanceId=q['InstanceId'], InstanceType=q['InstanceType'], Status='InUse')
        elif action == 'AddCommonBandwidthPackageIp':
            assert q['IpType'] == 'EIP' and not row.get('BandwidthPackageId')
            row.update(BandwidthPackageId=pid, BandwidthPackageBandwidth=self.packages[pid]['Bandwidth'],
                       SecondLimited=False, CommonBandwidthPackageIpBandwidth='0')
            members.append(dict(IpAddress=row['IpAddress'], AllocationId=eid, BandwidthPackageIpRelationStatus='BINDED'))
        elif action == 'ModifyCommonBandwidthPackageIpBandwidth':
            assert q['Bandwidth'] == str(self.plan['internet_max_bandwidth_out']) and row['BandwidthPackageId'] == pid
            if not self.skip_limit:
                row.update(SecondLimited=True, CommonBandwidthPackageIpBandwidth=q['Bandwidth'])
                next(r for r in members if r['AllocationId'] == eid)[shared.CAP_FIELD] = q['Bandwidth']
        elif action == 'RemoveCommonBandwidthPackageIp':
            assert row.pop('BandwidthPackageId') == pid
            members.remove(next(m for m in members if m['AllocationId'] == eid))
        elif action == 'UnassociateEipAddress':
            assert not q.get('Force') and q['InstanceType'] == 'EcsInstance'
            assert row.pop('InstanceId') == q['InstanceId']
            row['Status'] = 'Available'
        elif action == 'ReleaseEipAddress':
            assert row['Status'] == 'Available' and not row.get('BandwidthPackageId')
            del self.eips[eid]
        elif action == 'DeleteCommonBandwidthPackage':
            assert q['Force'] == 'false' and not members
            del self.packages[pid]
        else:
            raise AssertionError('unexpected VPC operation')
        return {}


class Lifecycle(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.lease = FakeLease(Path(temporary.name) / 'lease.json')
        poll = mock.patch.object(shared, 'POLL_ATTEMPTS', 3)
        poll.start()
        self.addCleanup(poll.stop)
        sleep = mock.patch.object(shared.time, 'sleep')
        self.sleep = sleep.start()
        self.addCleanup(sleep.stop)

    def setup_network(self):
        return shared.Network(self.lease).ensure(self.lease._refresh())

    def monitored_region(self, allowed):
        import alibaba_deployment as cloud
        self.lease = FakeLease(self.lease.path, n=10)
        self.lease.plan['monitored_budget'] = cloud.N50_POLICY
        token = cloud.budget_monitor.set(allowed)
        self.addCleanup(cloud.budget_monitor.reset, token)
        return self.lease

    def test_monitored_pairs_wait_for_first_limit_then_interleave(self):
        lease = self.monitored_region(lambda plan: True)
        self.assertEqual(len(self.setup_network()), 10)
        changes = [a for a, _ in lease.calls if not a.startswith('Describe')]
        create = 'CreateCommonBandwidthPackage'
        cap = 'ModifyCommonBandwidthPackageIpBandwidth'
        second = changes.index(create, 1)
        self.assertEqual(changes[:second].count(cap), 2)
        self.assertEqual(changes[second:second+4], [create]*4)
        self.assertEqual(changes.count(cap), 10)
        self.assertEqual(sum(row[0] == 'AssociateEipAddress' for row in lease.calls), 10)
        saved = lease.restart()
        self.assertTrue(saved.data['ready'])
        self.assertEqual(len({e['id'] for g in saved.groups for e in g['eips']}), 10)
        saved.destroy()
        self.assertFalse(lease.eips or lease.packages)

    def test_first_pair_without_limit_prevents_any_additional_packages(self):
        lease = self.monitored_region(lambda plan: True)
        lease.skip_limit = True
        with self.assertRaisesRegex(TimeoutError, 'secondary EIP limit'):
            self.setup_network()
        self.assertEqual((len(lease.packages), len(lease.eips)), (1, 1))
        lease.restart().destroy()
        self.assertFalse(lease.eips or lease.packages)

    def test_lost_monitor_aborts_every_pending_group_and_retains_teardown(self):
        lease = self.monitored_region(lambda plan: len(self.lease.eips) < 5)
        with self.assertRaisesRegex(ValueError, 'live traffic'):
            self.setup_network()
        self.assertEqual((len(lease.packages), len(lease.eips)), (5, 5))
        network = lease.restart()
        self.assertEqual(sum('id' in e for g in network.groups for e in g['eips']), 5)
        network.destroy()
        self.assertFalse(lease.eips or lease.packages)

    def test_compute_placement_and_exact_replay(self):
        lease = self.lease
        lease.delay['cbwp-0'] = 1
        projected = self.setup_network()
        self.sleep.assert_called_once_with(1)
        self.assertEqual([r['Bandwidth'] for r in lease.packages.values()], ['2000', '1000'])
        self.assertEqual([a for a, _ in lease.calls].count('ModifyCommonBandwidthPackageIpBandwidth'), 2)
        self.assertEqual(len({r['PublicIpAddress']['IpAddress'][0] for r in projected}), 3)
        self.assertEqual(lease.state['instances'], projected)
        lease.calls.clear()
        self.assertEqual(lease.restart().ensure(lease._refresh()), projected)
        self.assertTrue(all(action.startswith('Describe') for action, _ in lease.calls))
        lease.restart().destroy()
        self.assertFalse(lease.eips or lease.packages)
        lease.calls.clear()
        lease.restart().destroy()
        self.assertFalse(lease.calls)
        with self.assertRaises(ValueError):
            lease.restart().ensure(lease._refresh())

    def test_500_mbps_odd_region_order_cap_and_readback(self):
        lease = self.lease = FakeLease(self.lease.path, n=7)
        lease.plan['internet_max_bandwidth_out'] = 500
        self.assertEqual(len(self.setup_network()), 7)
        self.assertEqual([r['Bandwidth'] for r in lease.packages.values()], ['1000'] * 3 + ['500'])
        self.assertEqual([q['Bandwidth'] for a, q in lease.calls
                          if a == 'ModifyCommonBandwidthPackageIpBandwidth'], ['500'] * 6)
        network = lease.restart()
        self.assertEqual(network.data['verified_mbps_per_eip'], 500)
        network.verify(lease._refresh())
        with mock.patch.dict(lease.eips['eip-0'], {shared.CAP_FIELD: '1000'}), self.assertRaises(ValueError):
            network.verify(lease._refresh())
        with mock.patch.dict(lease.packages['cbwp-3'], Bandwidth='1000'), self.assertRaises(ValueError):
            network.verify(lease._refresh())
        network.destroy()
        self.assertFalse(lease.packages or lease.eips)

    def test_singletons_skip_secondary_cap_api(self):
        self.lease.plan['shared_bandwidth']['eips_per_package'] = 1
        self.setup_network()
        self.assertEqual(len(self.lease.packages), 3)
        self.assertNotIn('ModifyCommonBandwidthPackageIpBandwidth', [a for a, _ in self.lease.calls])

    def test_thirteen_hosts_batch_verification(self):
        self.lease = FakeLease(self.lease.path, n=13)
        rows = self.setup_network()
        self.assertEqual(len(rows), 13)
        self.lease.calls.clear()
        self.assertEqual(self.lease.restart().verify(self.lease._refresh()), rows)
        checks = [a for a, _ in self.lease.calls]
        self.assertEqual(checks.count('DescribeEipAddresses'), 1)
        self.assertEqual(checks.count('DescribeCommonBandwidthPackages'), 7)
        self.assertTrue(all(a.startswith('Describe') for a in checks))

    def test_real_controller_projection_and_destroy_order(self):
        from types import SimpleNamespace
        from alibaba_deployment import Lease, save
        from campaign_budget import Ledger

        fake = self.lease
        ledger = Ledger(fake.path.parent / 'budget.json')
        authorization = '1' * 64
        ledger.initialize(100_000, authorization)
        fake.plan.update(schema=1, profile='configured-evaluation-v1', lifetime_hours=1,
                         budget_cny=50, hourly_quote_cny=2, cost_margin_cny=5,
                         controller_cidr='192.0.2.10/32', instance_type='ecs.g9i.xlarge',
                         system_disk_gib=200, user_authorization='offline test only',
                         campaign_budget=dict(path=str(ledger.path), authorization_sha256=authorization))
        fake.plan['shared_bandwidth'].update(cny_per_gb=0.50, traffic_budget_cny=675)
        save(fake.path, fake.state)
        lease = object.__new__(Lease)
        lease.plan, lease.path, lease.state, lease.vpc = fake.plan, fake.path, fake.state, fake.vpc
        lease.models = SimpleNamespace(DescribeInstancesRequest=dict, DeleteInstancesRequest=dict)
        lease._reserve_campaign(3)
        self.assertEqual(ledger.snapshot()['reserved_fen'], 72_500)

        def ecs(action, request):
            if action == 'delete_instances':
                self.assertFalse(fake.eips or fake.packages)
                self.assertEqual(sorted(request['instance_id']), fake.state['batches'][0]['ids'])
                return {}
            self.assertEqual(action, 'describe_instances')
            tags = {'Tag': [dict(TagKey='DelugiRun', TagValue=fake.state['run_id'])]}
            return {'Instances': {'Instance': [dict(x, Tags=tags) for x in fake._refresh()]}}

        lease.call = ecs
        expected = lease.attach_network()
        self.assertEqual(lease.refresh(), expected)
        self.assertEqual(json.loads(fake.path.read_text())['instances'], expected)
        # ECS discovery can be down while the separate VPC API is healthy.
        with mock.patch.object(lease, '_refresh', side_effect=TimeoutError('ECS unavailable')):
            with self.assertRaisesRegex(TimeoutError, 'ECS unavailable'):
                lease.destroy()
        self.assertFalse(fake.eips or fake.packages)
        self.assertEqual(lease.destroy()['deletion_requested'], 3)
        self.assertTrue(lease.state['shared_network']['closed'])

    def test_definitive_quota_rejection_can_still_clean_up(self):
        for attribute in ('status_code', 'statusCode'):
            with self.subTest(attribute=attribute):
                self.lease = FakeLease(self.lease.path)
                error = RuntimeError('private request details')
                error.code = 'QuotaExceeded.Eip'
                setattr(error, attribute, 400)
                execute = self.lease.execute

                def refuse(action, q):
                    if action == 'AllocateEipAddress' and self.lease.eips:
                        raise error
                    return execute(action, q)

                with mock.patch.object(self.lease, 'execute', side_effect=refuse):
                    with self.assertRaisesRegex(RuntimeError, 'QuotaExceeded.Eip'):
                        self.setup_network()
                self.lease.restart().destroy()
                self.assertFalse(self.lease.packages or self.lease.eips)

    def test_first_frankfurt_package_refusal_releases_compute(self):
        self.frankfurt_rejection(1000, initializing=False)

    def test_smaller_package_refusal_while_ecs_still_initializing(self):
        self.frankfurt_rejection(500, initializing=True)

    def frankfurt_rejection(self, mbps, *, initializing):
        from types import SimpleNamespace
        import alibaba_deployment as cloud

        fake = self.lease = FakeLease(self.lease.path, n=7)
        fake.plan.update(region='eu-central-1', monitored_budget=cloud.N50_POLICY, schema=1,
                         internet_max_bandwidth_out=mbps,
                         profile='configured-evaluation-v1', lifetime_hours=1, budget_cny=19,
                         cost_margin_cny=.5, hourly_quote_cny=1.8, controller_cidr='192.0.2.10/32',
                         instance_type='ecs.g9i.xlarge', system_disk_gib=200, user_authorization='offline',
                         campaign_budget=dict(path=str(fake.path.parent/'ledger.json'), authorization_sha256='1'*64))
        fake.plan['shared_bandwidth'].update(cny_per_gb=.50, traffic_budget_cny=51)
        token = cloud.budget_monitor.set(lambda plan: True)
        self.addCleanup(cloud.budget_monitor.reset, token)
        error = RuntimeError('private response')
        error.status_code, error.code = 400, 'RISK.RISK_CONTROL_REJECTION'
        with mock.patch.object(fake, 'execute', side_effect=error):
            with self.assertRaisesRegex(shared._Refused, error.code) as raised:
                self.setup_network()
        self.assertNotIn('private response', str(raised.exception))
        self.assertEqual([a for a, _ in fake.calls], ['CreateCommonBandwidthPackage'])
        self.assertEqual(fake.calls[0][1]['Bandwidth'], 2 * mbps)
        self.assertTrue(fake.restart().groups[0]['refused'])
        lease = object.__new__(cloud.Lease)
        lease.plan, lease.path, lease.state, lease.vpc = fake.plan, fake.path, fake.state, fake.vpc
        lease.models = SimpleNamespace(DeleteInstancesRequest=dict)
        lease._refresh = fake._refresh
        if initializing:
            pending = RuntimeError('private ECS response')
            pending.status_code, pending.code = 403, 'IncorrectInstanceStatus.Initializing'
            lease.call = mock.Mock(side_effect=pending)
            result = lease.destroy()
            self.assertEqual((result['deletion_requested'], result['initializing']), (0, 7))
            self.assertFalse(lease.state.get('closed'))
            self.assertNotIn('private ECS response', fake.path.read_text())
            with mock.patch.object(lease, '_refresh', side_effect=ValueError('ownership mismatch')):
                with self.assertRaisesRegex(ValueError, 'ownership mismatch'):
                    lease.destroy()
            self.assertEqual(lease.call.call_count, 1)
            pending.status_code = 500
            with self.assertRaises(RuntimeError):
                lease.destroy()
            pending.status_code, pending.code = 403, 'InvalidOperation.DeletionProtection'
            with self.assertRaises(RuntimeError):
                lease.destroy()
        lease.call = mock.Mock()
        self.assertEqual(lease.destroy()['deletion_requested'], 7)
        self.assertEqual([a for a, _ in fake.calls[1:]], ['DescribeCommonBandwidthPackages'])
        lease.call.assert_called_once_with('delete_instances', dict(
            instance_id=[r['InstanceId'] for r in fake._refresh()], region_id='eu-central-1', force=True))
        self.assertTrue(lease.state['shared_network']['closed'])

    def test_risk_refusal_is_exact_and_cannot_clear_an_ambiguous_attempt(self):
        for status, suffix, prior in [(500, '', False), (400, '.OTHER', False), (400, '', True)]:
            with self.subTest(status=status, suffix=suffix, prior=prior):
                self.lease = FakeLease(self.lease.path)
                if prior:
                    with mock.patch.object(self.lease, 'vpc', side_effect=TimeoutError), self.assertRaises(RuntimeError):
                        self.setup_network()
                    self.lease.restart()
                error = RuntimeError('private response')
                error.status_code, error.code = status, 'RISK.RISK_CONTROL_REJECTION' + suffix
                with mock.patch.object(self.lease, 'execute', side_effect=error), self.assertRaises(RuntimeError):
                    self.setup_network()
                with self.assertRaisesRegex(ValueError, 'uncertain'):
                    self.lease.restart().destroy()

    def test_cannot_close_on_lost_unknown_result(self):
        with mock.patch.object(self.lease, 'vpc', side_effect=TimeoutError), self.assertRaises(RuntimeError):
            self.setup_network()
        with self.assertRaisesRegex(ValueError, 'uncertain'):
            self.lease.restart().destroy()
        self.assertTrue(all(a.startswith('Describe') for a, _ in self.lease.calls))
        self.assertFalse(self.lease.state['shared_network'].get('closed'))

    def test_cleanup_remains_possible_after_expiry(self):
        self.setup_network()
        self.lease.state['expires_at'] = '2000-01-01T00:00:00Z'
        with self.assertRaises(ValueError):
            self.setup_network()
        shared.Network(self.lease).destroy()
        self.assertFalse(self.lease.eips or self.lease.packages)

    def test_timed_out_create_reuses_saved_token_and_never_doubles(self):
        self.lease.lose = 'AllocateEipAddress'
        with self.assertRaises(RuntimeError) as error:
            self.setup_network()
        self.assertNotIn('sensitive', str(error.exception))
        self.lease.restart().ensure(self.lease._refresh())
        self.assertEqual((len(self.lease.eips), len(self.lease.packages)), (3, 2))
        calls = [q for action, q in self.lease.calls if action == 'AllocateEipAddress']
        self.assertEqual(calls[0], calls[1])

    def test_cleanup_of_lost_reply_never_provisions(self):
        for action in ('CreateCommonBandwidthPackage', 'AllocateEipAddress', 'AssociateEipAddress',
                       'AddCommonBandwidthPackageIp', 'ModifyCommonBandwidthPackageIpBandwidth'):
            with self.subTest(action=action):
                self.lease = FakeLease(self.lease.path)
                self.lease.lose = action
                with self.assertRaises(RuntimeError):
                    self.setup_network()
                self.lease.calls.clear()
                self.lease.restart().destroy()
                self.assertFalse(self.lease.eips or self.lease.packages)
                self.assertTrue(all(a.startswith(('Describe', 'Remove', 'Unassociate', 'Release', 'Delete'))
                                    for a, _ in self.lease.calls))

    def test_retry_cleanup_after_lost_release_replies(self):
        for action in ('RemoveCommonBandwidthPackageIp', 'UnassociateEipAddress',
                       'ReleaseEipAddress', 'DeleteCommonBandwidthPackage'):
            with self.subTest(action=action):
                self.lease = FakeLease(self.lease.path)
                self.setup_network()
                self.lease.lose = action
                with self.assertRaises(RuntimeError):
                    self.lease.restart().destroy()
                self.lease.restart().destroy()
                self.assertFalse(self.lease.eips or self.lease.packages)

    def test_no_implicit_secondary_limit(self):
        self.lease.skip_limit = True
        with self.assertRaisesRegex(TimeoutError, 'secondary'):
            self.setup_network()
        self.assertFalse(self.lease.state['shared_network']['ready'])
        self.lease.restart().destroy()

    def test_limit_poll_waits_for_modifying_package_and_active_secondary_setting(self):
        execute = self.lease.execute
        pending = []

        def updating(action, fields):
            reply = copy.deepcopy(execute(action, fields))
            if action in ('AddCommonBandwidthPackageIp', 'ModifyCommonBandwidthPackageIpBandwidth'):
                pending.append('Modifying')
                if action.startswith('Modify'):
                    pending.append('inactive')
            elif action == 'DescribeCommonBandwidthPackages' and pending[:1] == ['Modifying']:
                reply['CommonBandwidthPackages']['CommonBandwidthPackage'][0]['Status'] = pending.pop(0)
            elif action == 'DescribeEipAddresses' and pending[:1] == ['inactive']:
                pending.pop()
                reply['EipAddresses']['EipAddress'][0]['SecondLimited'] = False
            return reply

        with mock.patch.object(self.lease, 'execute', side_effect=updating):
            self.setup_network()
        self.assertFalse(pending)
        self.assertEqual(self.sleep.call_count, 7)  # Three joins and two two-step cap changes.
        self.assertEqual([a for a, _ in self.lease.calls].count('ModifyCommonBandwidthPackageIpBandwidth'), 2)

    def test_modifying_cannot_hide_meter_drift(self):
        execute = self.lease.execute

        def drift(action, fields):
            reply = execute(action, fields)
            if action == 'AddCommonBandwidthPackageIp':
                self.lease.packages['cbwp-0'].update(Status='Modifying', InternetChargeType='PayByBandwidth')
            return reply

        with mock.patch.object(self.lease, 'execute', side_effect=drift):
            with self.assertRaisesRegex(ValueError, 'meter'):
                self.setup_network()
        self.sleep.assert_not_called()

    def test_verification_rejects_drift_without_repair(self):
        self.setup_network()
        self.lease.calls.clear()
        for resource, changes in [
            (self.lease.packages['cbwp-0'], dict(Bandwidth='1500')),
            (self.lease.packages['cbwp-0'], dict(InternetChargeType='PayByBandwidth')),
            (self.lease.eips['eip-0'], dict(BandwidthPackageBandwidth='500')),
            (self.lease.eips['eip-0'], dict(SecondLimited=False)),
            (self.lease.eips['eip-2'], dict(SecondLimited=True)),
            (self.lease.eips['eip-0'], dict(CommonBandwidthPackageIpBandwidth='999')),
            (self.lease.eips['eip-0'], dict(InstanceType='NetworkInterface')),
            (self.lease.eips['eip-0'], dict(InstanceId='i-foreign')),
            (self.lease.eips['eip-0'], dict(ChargeType='PrePaid')),
            (self.lease.eips['eip-0'], dict(IpAddress='47.1.9.2')),
        ]:
            with self.subTest(changes=changes), mock.patch.dict(resource, changes), self.assertRaises(ValueError):
                self.lease.restart().verify(self.lease._refresh())
        with self.assertRaises(ValueError):
            hosts = self.lease._refresh()
            hosts[0]['EipAddress']['AllocationId'] = 'eip-different'
            self.lease.restart().verify(hosts)
        self.assertTrue(all(a.startswith('Describe') for a, _ in self.lease.calls))

    def test_foreign_attachments_and_ownership_block_cleanup(self):
        self.lease = FakeLease(self.lease.path, n=2)
        self.setup_network()
        eip = self.lease.eips['eip-0']
        group = self.lease.packages['cbwp-0']
        self.lease.calls.clear()
        for target, changes in [
            (group, dict(Name='other')),
            (eip, dict(Description='other')),
            (group, dict(PublicIpAddresses={'PublicIpAddresse': [{'AllocationId': 'eip-foreign'}]})),
            (eip, dict(InstanceId='i-unrelated')),
            (eip, dict(BandwidthPackageId='cbwp-other')),
        ]:
            with self.subTest(changes=changes), mock.patch.dict(target, changes), self.assertRaises(ValueError):
                self.lease.restart().destroy()
        self.assertTrue(all(a.startswith('Describe') for a, _ in self.lease.calls))

    def test_cleanup_verifies_each_group_independently_and_preserves_single_error(self):
        self.setup_network()
        with mock.patch.dict(self.lease.packages['cbwp-0'], Name='unrelated'):
            with self.assertRaisesRegex(ValueError, 'ownership mismatch'):
                self.lease.restart().destroy()
        self.assertEqual(set(self.lease.packages), {'cbwp-0'})
        self.assertEqual(set(self.lease.eips), {'eip-0', 'eip-1'})
        network = self.lease.restart()
        self.assertEqual(network.data['cleanup_failed_groups'], [0])
        self.assertFalse(network.data.get('closed'))
        network.destroy()
        self.assertTrue(network.data['closed'])
        self.assertNotIn('cleanup_failed_groups', network.data)

    def test_multiple_cleanup_failures_keep_ledger_open_and_try_last_group(self):
        self.lease = FakeLease(self.lease.path, n=6)
        self.setup_network()
        with mock.patch.dict(self.lease.eips['eip-0'], InstanceId='i-other'), \
             mock.patch.dict(self.lease.packages['cbwp-1'], Name='unrelated'):
            with self.assertRaisesRegex(RuntimeError, r'groups \[0, 1\]'):
                self.lease.restart().destroy()
        self.assertEqual(set(self.lease.packages), {'cbwp-0', 'cbwp-1'})
        self.assertEqual(set(self.lease.eips), {'eip-0', 'eip-1', 'eip-2', 'eip-3'})
        network = self.lease.restart()
        self.assertEqual(network.data['cleanup_failed_groups'], [0, 1])
        self.assertFalse(network.data.get('closed'))
        network.destroy()
        self.assertFalse(self.lease.packages or self.lease.eips)

    def test_invalid_profile_or_placement_never_calls_provider(self):
        for size in (0, 3, True):
            with mock.patch.dict(self.lease.plan['shared_bandwidth'], eips_per_package=size), self.assertRaises(ValueError):
                self.setup_network()
        with self.assertRaises(ValueError):
            rows = self.lease._refresh()
            rows[0]['PublicIpAddress']['IpAddress'] = ['47.0.0.1']
            shared.Network(self.lease).ensure(rows)
        self.assertFalse(self.lease.calls)

    def test_sdk_request_envelope_and_new_field_passthrough(self):
        try:
            from alibabacloud_vpc20160428.client import Client
            from alibabacloud_vpc20160428 import models
        except ImportError:
            self.skipTest('optional VPC SDK unavailable')
        with mock.patch.object(Client, 'call_api') as call:
            invoke = shared.client({'AccessKey ID': 'offline', 'AccessKey Secret': 'offline'}, 'eu-west-1')
            row = {'CommonBandwidthPackageIpBandwidth': '1000'}
            body = dict(RequestId='r', EipAddresses={'EipAddress': [row]})
            call.return_value = {'body': body}
            self.assertEqual(invoke('DescribeEipAddresses', PageSize=50, AllocationId='eip-1'), body)
            params, request, runtime = call.call_args.args
            self.assertEqual(params.action, 'DescribeEipAddresses')
            self.assertEqual((params.method, params.protocol, params.version), ('POST', 'HTTPS', '2016-04-28'))
            self.assertEqual(request.query, {'RegionId': 'eu-west-1', 'PageSize': '50', 'AllocationId': 'eip-1'})
            self.assertFalse(runtime.autoretry)
            # Exercise every RPC against this SDK's generated input schema with
            # signed transport replaced before any request leaves the process.
            self.setup_network()
            self.lease.restart().destroy()
            for action, fields in self.lease.calls:
                with self.subTest(action=action):
                    invoke(action, **fields)
                    query = call.call_args.args[1].query
                    sdk_input = getattr(models, action + 'Request')().from_map(query)
                    input_map = sdk_input.to_map()  # Optional lists default to [].
                    self.assertEqual({k: input_map.get(k) for k in query}, query)

    def test_sdk_http_boundary_rejection_and_untyped_limit(self):
        from io import BytesIO
        from types import SimpleNamespace
        try:
            from alibabacloud_tea_openapi.client import DaraCore
            from alibabacloud_vpc20160428.client import Client
        except ImportError:
            self.skipTest('optional VPC SDK transport unavailable')

        def http(status, **body):
            body['RequestId'] = 'fixture'
            return SimpleNamespace(status_code=status, headers={'content-type': 'application/json'},
                                   body=BytesIO(json.dumps(body).encode()))

        # Exercise real do_request JSON and HTTP error decoding with networking
        # disabled. Numeric status and the VPC Code must both survive decoding.
        with mock.patch('socket.socket.connect', side_effect=AssertionError('unexpected network')), \
             mock.patch.object(DaraCore, 'do_action') as send:
            self.lease.vpc = shared.client({'AccessKey ID': 'offline', 'AccessKey Secret': 'offline'}, 'eu-west-1')
            send.return_value = http(400, Code='BandwidthPackage.QuotaExceeded', Message='private request')
            with self.assertRaisesRegex(shared._Refused, 'BandwidthPackage.QuotaExceeded') as err:
                self.setup_network()
            self.assertNotIn('private request', str(err.exception))
            self.assertTrue(self.lease.restart().groups[0]['refused'])
            member = {'BandwidthPackageIpRelationStatus': 'BINDED', 'CommonBandwidthPackageIpBandwidth': '1000',
                      'IpAddress': '47.99.10.1', 'AllocationId': 'eip-0', 'IpType': 'EIP'}
            package = {'PublicIpAddresses': {'PublicIpAddresse': [member]}, 'ISP': 'BGP'}
            send.return_value = http(200, CommonBandwidthPackages={'CommonBandwidthPackage': [package]}, TotalCount=1)
            result = self.lease.vpc('DescribeCommonBandwidthPackages', BandwidthPackageId='cbwp-0')
            row = result['CommonBandwidthPackages']['CommonBandwidthPackage'][0]
            self.assertEqual(shared._members(row)['eip-0'], member)
            self.assertEqual(send.call_count, 2)


if __name__ == '__main__':
    unittest.main()

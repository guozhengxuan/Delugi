"""Provider-free integration tests for the one-wave Aliyun acquisition."""
from pathlib import Path
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import fabric_n50_monitor_test as fleets
import fabric_routing_test as routing
import fabric_traffic_watch_test as pipes
from bench import instance, monitored
from bench.config import read
import alibaba_deployment as cloud
import alibaba_host_keys


class ParallelAcquire(unittest.TestCase):
    def setUp(self):
        self.lease_class = cloud.Lease
        f = self.f = fleets.FiftyHostMonitorTest()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.switch_to_31()
        f.settings.data.update(timeouts=dict(provision_s=10, poll_s=.01, install_s=10),
                               ports=dict(consensus=8000), loom_settings='fixture')
        self.cost = monitored.FleetCost(f.plans)
        self.started = threading.Barrier(5, timeout=5)
        self.reserved = threading.Barrier(5, timeout=5)
        self.installed = threading.Event()
        self.cancel = threading.Event()
        self.confirmed, self.deleted = [], []
        self.acknowledge = Mock()
        self.acknowledge.wait.side_effect = self.enroll
        self.reject = False
        f.provider.side_effect = self.lease
        self.enterContext(patch.object(instance.alibaba_bandwidth_quotas, 'inspect', return_value={'passed':True}))
        self.enterContext(patch.object(alibaba_host_keys, 'inspect_keys', self.inspect))
        self.enterContext(patch.object(monitored.os, 'setsid'))
        self.enterContext(patch.object(monitored.multiprocessing, 'parent_process',
                                       return_value=SimpleNamespace(is_alive=lambda: True)))
        self.enterContext(patch.object(monitored, 'threading',
                                       SimpleNamespace(Event=threading.Event, Thread=Mock())))
        self.enterContext(patch.object(instance.InstanceManager, '_hosts', self.hosts))
        self.overlay = self.enterContext(patch.object(instance.InstanceManager, '_overlay'))
        self.enterContext(patch.object(instance.prep, 'validate_hosts'))
        self.enterContext(patch.object(instance.prep, 'Connection', side_effect=lambda h: h))
        self.real_install = instance.aliyun_packages.install
        self.enterContext(patch.object(instance.aliyun_packages, 'install', self.install))
        f.bench.remote = self.run_sweep

    def lease(self, path):
        # Actual durable budget transitions. The provider and SSH are entirely fake.
        lease = object.__new__(self.lease_class)
        lease.path = Path(path)
        lease.state = read(path)
        lease.plan = lease.state['plan']
        def launch(amount):
            cloud.require_monitor(lease.plan)
            self.started.wait()  # A serial first region or a bounded wave cannot pass.
            ledger = lease._reserve_campaign(amount)
            self.reserved.wait()
            keys = [f'i{h["replica"]:03}' for h in self.f.hosts if h['region'] == lease.plan['region']]
            ids = ['i-' + k for k in keys]
            ledger.launched(lease.state['run_id'], ids)
            lease.state.update(instances=[dict(InstanceId=k, Status='Running') for k in reversed(ids)])
            cloud.save(path, lease.state)
        def destroy():
            self.deleted.append(lease.plan['region'])
            cloud.save(path, dict(lease.state, closed=True))
            return dict(closed=True)
        lease.launch = launch
        lease.refresh = lease.attach_network = lambda: lease.state['instances']
        lease.destroy = destroy
        return lease

    def inspect(self, path, auth):
        index = int(path.stem[-1])
        if index != 4:
            # The fifth region must be able to install before the first is ready.
            self.assertTrue((self.cancel if self.reject else self.installed).wait(5))
        auth.mkdir()
        (auth/'known_hosts').write_text(str(index))
        return {'status':'verified'}

    def hosts(self, rows, known, offset=0):
        result = []
        for i, (lease, row) in enumerate(rows, offset):
            self.assertEqual(row['InstanceId'], f'i-i{i:03}')
            result.append(dict(replica=i, region=lease.plan['region'], known_hosts_file=str(known)))
        return result

    def enroll(self, timeout):
        hosts = read(self.f.root/'meter-hosts.json')
        self.cost.check_join(self.confirmed, hosts)
        if self.reject:
            self.cancel.set()
            return False
        self.confirmed = hosts
        return True

    def install(self, conn, h, root, *, align, timeout, cancelled):
        self.assertTrue(align)
        self.assertIn(h, self.confirmed)
        self.assertFalse(cancelled.is_set())
        self.installed.set()

    def run_sweep(self, name, **kwargs):
        manager = self.f.bench.manager_factory(self.f.settings, 31)
        hosts = manager.create()['hosts']
        self.assertEqual([h['replica'] for h in hosts], list(range(31)))
        self.assertEqual((manager.root/'known_hosts').read_text(), '01234')
        manager.action('destroy', expected_root=manager.root)
        return dict(status='complete')

    def execute(self):
        f = self.f
        start = time.monotonic(), time.time()
        monitored._worker(None, {}, f.auth, start, SimpleNamespace(value=start[0]), self.acknowledge,
                          threading.Event(), self.cancel, monitored._binding(f.bench, f.plans))

    def check_cleanup(self):
        self.assertIsNone(cloud.budget_monitor.get())
        self.assertCountEqual(self.deleted, [p['region'] for p in self.f.plans])
        snapshot = self.f.book.snapshot()
        self.assertEqual(snapshot['reserved_fen'], 35000)
        self.assertEqual([l['status'] for l in snapshot['leases'].values()], ['active'] * 5)

    def test_all_regions_launch_at_once_install_on_first_sample_and_restore_plan_order(self):
        self.execute()
        self.assertEqual([h['replica'] for h in self.confirmed[:6]], list(range(25,31)))
        self.assertEqual(self.overlay.call_args.kwargs['prepared'], set(range(31)))
        self.check_cleanup()

    def test_meter_refusal_prevents_install_and_rolls_back_all_five_exact_leases(self):
        self.reject = True
        with self.assertRaisesRegex(TimeoutError, 'meter'):
            self.execute()
        self.assertFalse(self.installed.is_set())
        self.overlay.assert_not_called()
        self.check_cleanup()

    def test_lost_region_revokes_authority_during_another_regions_meter_wait(self):
        in_meter, rejected = threading.Event(), threading.Event()
        gates = threading.Barrier(5, timeout=5)
        def inspect(path, auth):
            gates.wait()
            if path.stem == 'lease-4':
                return self.inspect(path, auth)
            self.assertTrue(in_meter.wait(5))
            if path.stem == 'lease-1':
                raise ValueError('pinned host mismatch')
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    cloud.require_monitor(read(path)['plan'])
                except ValueError:
                    rejected.set()
                    raise
                time.sleep(.01)
            self.fail('sibling allocation authority still live')
        def wait_for_revocation(timeout):
            in_meter.set()
            self.assertTrue(rejected.wait(5))
            return True
        self.acknowledge.wait.side_effect = wait_for_revocation
        with patch.object(alibaba_host_keys, 'inspect_keys', inspect), \
                self.assertRaisesRegex(ValueError, 'pinned host mismatch'):
            self.execute()
        self.assertFalse(self.installed.is_set())
        self.overlay.assert_not_called()
        self.check_cleanup()

    def test_install_cancellation_prevents_second_apt_phase(self):
        host = dict(replica=0, python_executable='/usr/bin/python3')
        def update(*args, **kwargs):
            self.cancel.set()
            return SimpleNamespace(returncode=0, stderr=b'')
        conn = Mock()
        conn.command.side_effect = update
        with self.assertRaisesRegex(RuntimeError, 'cancelled'):
            self.real_install(conn, host, self.f.root, align=True, timeout=3, cancelled=self.cancel)
        conn.command.assert_called_once()

    def test_missing_duplicate_or_replaced_host_never_admitted(self):
        group = self.f.hosts[25:]
        self.cost.check_join([], group)
        for new in (group[:-1], group + group, self.f.hosts[:7] + group,
                    [dict(group[0], replica=1), *group[1:]]):
            with self.assertRaisesRegex(ValueError, 'placement'):
                self.cost.check_join([], new)
        with self.assertRaisesRegex(ValueError, 'placement'):
            self.cost.check_join(group, group + group)


class ParallelFirewall(unittest.TestCase):
    def test_all_readbacks_must_pass_before_concurrent_authorization(self):
        fixture = routing.ManagedRouting()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        readbacks = threading.Barrier(5, timeout=5)
        permissions = threading.Barrier(5, timeout=5)
        def authorize(operation, request):
            self.assertTrue(all(lease._refresh.called for lease in fixture.leases))
            permissions.wait()
        for lease in fixture.leases:
            lease._refresh.side_effect = readbacks.wait
            lease.call.side_effect = authorize
        manager = fixture.manager
        manager._overlay(fixture.hosts, fixture.leases, prepared=set(range(50)))
        for lease in fixture.leases:
            lease.call.assert_called_once()
            lease.call.reset_mock()
            lease._refresh.side_effect = None
        fixture.leases[-1]._refresh.side_effect = RuntimeError('readback failed')
        with self.assertRaisesRegex(RuntimeError, 'readback failed'):
            manager._overlay(fixture.hosts, fixture.leases, prepared=set(range(50)))
        for lease in fixture.leases:
            lease.call.assert_not_called()


class OutOfOrderWatch(unittest.TestCase):
    def test_real_pipes_keep_session_identity_and_bill_the_correct_region(self):
        p = pipes.TrafficWatchTest()
        self.addCleanup(p.doCleanups)
        p.setUp()
        self.addCleanup(p.tearDown)
        cost = monitored.FleetCost([dict(region=r, maximum_instances=2) for r in ('west','east')])
        hosts = p.hosts[2:] + p.hosts[:2]
        with pipes.tw.TrafficWatch(hosts[:2], 'eth0', p.receipt, replica_regions=cost.regions) as watch:
            cost.record(watch.poll(), 2, enrolled=hosts[:2])
            self.assertEqual(cost.charged, {'west':0, 'east':500_000_000})
            watch.extend(hosts)
            (p.dirs[0]/'eth0/statistics/tx_bytes').write_text('125000056')
            row = watch.poll()
            self.assertEqual([h['replica'] for h in row['hosts']], [2,3,0,1])
            cost.record(row, 4, enrolled=hosts)
            self.assertEqual(cost.charged, {'west':500_000_000, 'east':500_000_056})
            invalid = dict(row, hosts=row['hosts'][::-1], sequence=3)
            with self.assertRaisesRegex(RuntimeError, 'placement'):
                cost.record(invalid, 4)


if __name__ == '__main__':
    unittest.main()

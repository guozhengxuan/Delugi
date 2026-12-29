"""Exercise the monitored controller with temporary ledgers and fake providers."""
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'benchmark'))
from bench import monitored
from bench.config import read
from bench.instance import InstanceManager
import alibaba_deployment as cloud
import campaign_budget


class DirectIPv4Test(unittest.TestCase):
    def test_independent_nonproxied_sources_must_agree(self):
        for addr, other in [('1.1.1.1', '1.1.1.1'), ('1.1.1.1', '8.8.8.8'), ('10.0.0.1', '10.0.0.1')]:
            with patch.object(monitored.subprocess, 'run', side_effect=[
                    SimpleNamespace(stdout=s+'\n') for s in (addr, other)]) as call:
                if addr == other and addr == '1.1.1.1':
                    self.assertEqual(monitored.direct_controller(), addr+'/32')
                else:
                    with self.assertRaises(ValueError):
                        monitored.direct_controller()
                for args in call.call_args_list:
                    cmd = args.args[0]
                    self.assertEqual(cmd[cmd.index('--noproxy')+1], cmd[-1].split('//')[1])


class MonitoredFabricTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.provider = self.enterContext(patch.object(cloud, 'Lease', side_effect=AssertionError('no SDK')))
        self.meter = self.enterContext(patch.object(monitored, 'TrafficWatch'))
        self.direct = self.enterContext(patch.object(monitored, 'direct_controller', return_value='192.0.2.7/32'))
        self.ctx = self.enterContext(patch.object(monitored.multiprocessing, 'get_context')).return_value
        self.policy = dict(stop_seconds=3300, stop_bytes=30_000_000_000)
        self.auth = dict(plan_sha256='a' * 64, budget_fen=5000, monitored_budget=self.policy)
        self.ledger = campaign_budget.Ledger(base / 'ledger.json')
        digest = campaign_budget.digest(self.auth)
        self.ledger.initialize(5000, digest)
        self.regions = ['eu-central-1', 'eu-west-1', 'ap-southeast-1', 'ap-northeast-2']
        self.paths = []
        for region in self.regions:
            path = base / f'{region}.json'
            cloud.save(path, dict(
                schema=1, profile='configured-evaluation-v1', maximum_instances=1,
                region=region, instance_type='ecs.g9i.xlarge', system_disk_gib=200,
                controller_cidr='192.0.2.7/32', user_authorization='offline test',
                budget_cny=3, cost_margin_cny=.5, hourly_quote_cny=1, lifetime_hours=1,
                internet_charge_type=cloud.METER, internet_max_bandwidth_out=1000,
                shared_bandwidth=dict(eips_per_package=1, cny_per_gb=.8, traffic_budget_cny=9.5),
                campaign_budget=dict(path=str(self.ledger.path), authorization_sha256=digest),
                monitored_budget=self.policy))
            self.paths.append(str(path))
        self.bed = dict(inventory=None, overlay={'port': 12345}, lease_plans=self.paths)
        self.settings = SimpleNamespace(root=base / 'run', data=dict(
            keep_alive=False, testbeds={'4': self.bed}, ssh=dict(interface='eth0'),
            timeouts=dict(provision_s=10, poll_s=1)))
        self.bench = SimpleNamespace(settings=self.settings, validate=Mock(),
                                     plan=dict(plan_sha256='a' * 64, config=dict(committees=[4])))
        self.enterContext(patch.object(monitored, 'Bench', return_value=self.bench))

    def test_valid_once_even_if_previous_reservation_was_cancelled(self):
        plans = monitored.validate(self.bench, self.auth)
        self.assertEqual([p['region'] for p in plans], self.regions)
        self.ledger.reserve('previous', 1250, campaign_budget.digest(plans[0]))
        self.ledger.cancel('previous')
        self.assertEqual(self.ledger.snapshot()['available_fen'], 5000)
        with self.assertRaisesRegex(ValueError, 'single-use'):
            monitored.supervise('unused', {}, self.auth)
        self.ctx.Process.assert_not_called()

    def test_preexisting_run_directory_is_never_reused(self):
        self.settings.root.mkdir()
        with self.assertRaises(FileExistsError):
            monitored.supervise('unused', {}, self.auth)
        self.ctx.Process.assert_not_called()

    def test_proxy_address_is_rejected_before_spending(self):
        self.direct.return_value = '192.0.2.8/32'
        with self.assertRaisesRegex(ValueError, 'direct public'):
            monitored.supervise('unused', {}, self.auth)
        self.ctx.Process.assert_not_called()

    def test_replacement_requires_bound_prior_cost_and_separate_authorization(self):
        auth = dict(self.auth, prior_setup_fen=500, original_start_unix=100,
                    prior_teardown_sha256='f' * 64)
        with self.assertRaisesRegex(ValueError, 'separate authorization'):
            monitored.validate(self.bench, auth)
        auth['replacement_authorization'] = 'fixture'
        book = campaign_budget.Ledger(self.ledger.path.with_name('replacement.json'))
        book.initialize(4500, campaign_budget.digest(auth))
        for path in self.paths:
            p = read(path)
            p['shared_bandwidth']['traffic_budget_cny'] = 8.25
            p['campaign_budget'].update(path=str(book.path), authorization_sha256=campaign_budget.digest(auth))
            cloud.save(path, p)
        self.assertEqual(sum(map(cloud.reservation_fen, monitored.validate(self.bench, auth))), 4500)
        with self.assertRaisesRegex(ValueError, 'original one-hour'):
            monitored.supervise('unused', {}, auth)
        self.ctx.Process.assert_not_called()

    def test_authorization_binds_campaign_and_fresh_four_region_placement(self):
        for obj, change in [
                (self.auth, {'plan_sha256': 'b' * 64}), (self.auth, {'budget_fen': 5001}),
                (self.auth, {'unexpected': 'changes the digest'}),
                (self.bench.plan['config'], {'committees': [4, 10]}),
                (self.settings.data, {'keep_alive': True}), (self.bed, {'inventory': 'existing'}),
                (self.bed, {'overlay': None}), (self.bed, {'lease_plans': [self.paths[0]] * 4})]:
            with self.subTest(change=change), patch.dict(obj, change), self.assertRaises(ValueError):
                monitored.validate(self.bench, self.auth)
        cloud.save(self.paths[0], dict(read(self.paths[0]), budget_cny=3.01))
        with self.assertRaises(ValueError):
            monitored.validate(self.bench, self.auth)

    def test_first_limit_wins_including_exact_boundary_and_clock_changes(self):
        monitored.check(self.policy, 3299.999, {'total_bytes': 29_999_999_999})
        with self.assertRaises(TimeoutError):
            monitored.check(self.policy, 3300)
        with self.assertRaisesRegex(RuntimeError, 'traffic'):
            monitored.check(self.policy, 100, {'total_bytes': 30_000_000_000})
        for mono, wall in ((3400, 0), (105, 3500)):
            with patch.object(monitored.time, 'monotonic', return_value=mono), \
                    patch.object(monitored.time, 'time', return_value=wall), self.assertRaises(TimeoutError):
                monitored.check(self.policy, monitored._elapsed((100, 200)))

    def simulate_stop(self, samples, error, reason):
        events = [Mock() for _ in range(3)]
        metered, teardown, cancel = events
        teardown.is_set.return_value = False
        self.ctx.Event.side_effect = events
        worker = self.ctx.Process.return_value
        worker.start.side_effect = lambda: cloud.save(self.settings.root / 'meter-hosts.json',
                                                       [dict(region=r) for r in self.regions])
        worker.is_alive.side_effect = [True] * len(samples) + [False]
        worker.exitcode = 1
        poll = self.meter.return_value.__enter__.return_value.poll
        poll.side_effect = samples
        with patch.object(monitored, 'cleanup') as cleanup, self.assertRaisesRegex(error, reason):
            monitored.supervise('unused', {}, self.auth)
        cancel.set.assert_called_once()
        cleanup.assert_called_once_with(self.settings)
        self.assertEqual(read(self.settings.root / 'stop.json')['reason'], error.__name__)
        self.assertEqual(worker.start.call_count, 1)
        return metered

    def test_initial_sample_at_limit_cancels_before_peer_access(self):
        metered = self.simulate_stop([dict(total_bytes=self.policy['stop_bytes'])], RuntimeError, 'traffic')
        metered.set.assert_not_called()

    def test_lost_meter_after_valid_sample_cancels_and_preserves_last_spend(self):
        row = dict(total_bytes=1_000_000_000, traffic_fen=80, sequence=1, unix_ns=123)
        metered = self.simulate_stop([row, TimeoutError('heartbeat lost')], TimeoutError, 'heartbeat')
        metered.set.assert_called_once()
        status = read(self.settings.root / 'spend.json')
        self.assertEqual({k: status[k] for k in row}, row)

    def test_stop_closes_fleet_and_meter_before_replaying_sealed_trials(self):
        import offline_campaign
        self.bench.offline_verifiers = {'raptr':{}}
        self.bench.outcome = lambda state, _: state
        root = self.settings.root
        worker = self.ctx.Process.return_value
        worker.exitcode = 1
        worker.is_alive.side_effect = [True, False]
        def interrupt():
            cloud.save(root/'runs/sweep/state.json', dict(status='failed', active_trial=None))
        worker.start.side_effect = interrupt
        metered, teardown, cancel = (Mock() for _ in range(3))
        teardown.is_set.return_value = False
        self.ctx.Event.side_effect = [metered, teardown, cancel]
        def verify(*args, released):
            self.assertIsNone(sys.exc_info()[0])
            self.assertIs(released, True)
            self.assertTrue(read(root/'end.json')['confirmed_release'])
            cancel.set.assert_called_once()
            cleanup.assert_called_once_with(self.settings)
            return dict(status='failed')
        with patch.object(monitored, '_elapsed', return_value=self.policy['stop_seconds']), \
                patch.object(monitored, 'cleanup', return_value=True) as cleanup, \
                patch.object(offline_campaign, 'finish', side_effect=verify) as replay, \
                self.assertRaises(TimeoutError):
            monitored.supervise('unused', {}, self.auth)
        replay.assert_called_once()
        self.assertEqual(read(root/'outcome.json')['status'], 'failed')

    def fleet(self, nodes=4, regions=4):
        manager = InstanceManager(self.settings, nodes)
        root = manager.base / 'owned'
        paths = [str(root / f'lease-{i}.json') for i in range(regions)]
        for path in paths:
            cloud.save(path, dict(closed=False))
        cloud.save(root / 'testbed.json', dict(schema=1, closed=False, leases=paths))
        cloud.save(manager.pointer, dict(directory=str(root)))
        return manager, root, paths

    def bind(self, root):
        cloud.save(self.settings.root / 'runs/sweep/fleet-identities/4.json', dict(directory=str(root)))

    def test_standalone_reacquisition_cannot_reuse_monitored_fleet(self):
        manager, root, _ = self.fleet()
        record = read(root/'testbed.json')
        cloud.save(root/'testbed.json', dict(record, identity=manager.identity(), status='ready'))
        with self.assertRaisesRegex(ValueError, 'monitored testbeds'):
            manager.create()
        self.provider.assert_not_called()
        self.assertFalse(manager.load(expected_root=root)['closed'])

    def test_release_requires_every_respective_lease_once(self):
        manager, root, paths = self.fleet()
        self.bind(root)
        for path in paths:
            cloud.save(path, dict(closed=True))
        for bad in (paths[:-1], paths[:-1]+paths[:1]):
            cloud.save(root/'testbed.json', dict(schema=1, closed=True, leases=bad))
            with self.assertRaisesRegex(RuntimeError, 'regional leases'):
                monitored.cleanup(self.settings)
        cloud.save(root/'testbed.json', dict(schema=1, closed=True, leases=paths))
        self.assertIs(monitored.cleanup(self.settings), True)
        self.provider.assert_not_called()

    def test_cleanup_never_targets_an_unbound_or_replaced_fleet(self):
        manager, root, _ = self.fleet()
        with self.assertRaisesRegex(RuntimeError, 'identity'):
            monitored.cleanup(self.settings)
        self.bind(root)
        cloud.save(manager.pointer, dict(directory=str(manager.base / 'replacement')))
        with self.assertRaisesRegex(ValueError, 'replaced'):
            monitored.cleanup(self.settings)
        self.provider.assert_not_called()

    def test_cleanup_retries_shared_ledger_lock_but_propagates_unrelated_errors(self):
        manager, _, paths = self.fleet()
        destroy = Mock(side_effect=[ValueError('another campaign budget operation is running'),
                                    {'closed': True}, ValueError('wrong owner')])
        self.provider.side_effect = lambda path: SimpleNamespace(destroy=destroy)
        with patch.object(monitored.time, 'sleep') as sleep:
            self.assertTrue(manager._destroy_region(paths[0])['closed'])
            with self.assertRaisesRegex(ValueError, 'wrong owner'):
                manager._destroy_region(paths[1])
        self.assertEqual(destroy.call_count, 3)
        sleep.assert_called_once()

    def test_five_regions_start_teardown_before_any_region_finishes(self):
        manager, root, paths = self.fleet(nodes=50, regions=5)
        started = threading.Barrier(len(paths), timeout=3)

        def release(path):
            started.wait()
            cloud.save(path, dict(closed=True))
            return dict(closed=True)

        self.provider.side_effect = lambda path: SimpleNamespace(destroy=lambda: release(path))
        manager.action('destroy', expected_root=root)
        self.assertTrue(manager.load(expected_root=root)['closed'])
        self.assertTrue(all(read(p)['closed'] for p in paths))

    def test_parallel_cleanup_persists_failed_region_and_recovers_exact_leases(self):
        manager, root, paths = self.fleet()
        self.bind(root)
        started = threading.Barrier(4, timeout=3)

        def release(path):
            started.wait()  # Every region must begin before any region completes.
            if path == paths[0]:
                raise RuntimeError('regional failure')
            cloud.save(path, dict(closed=True))
            return dict(closed=True)

        self.provider.side_effect = lambda path: SimpleNamespace(destroy=lambda: release(path))
        with self.assertRaisesRegex(RuntimeError, 'cleanup pending'):
            manager.action('destroy', expected_root=root)
        state = manager.load(expected_root=root)
        self.assertFalse(state['closed'])
        self.assertEqual(state['cleanup_failures'], [dict(index=0, error_type='RuntimeError')])
        self.assertEqual([read(p)['closed'] for p in paths], [False, True, True, True])

        def recover(path):
            cloud.save(path, dict(closed=True))
            return dict(closed=True)

        self.provider.side_effect = lambda path: SimpleNamespace(destroy=lambda: recover(path))
        monitored.cleanup(self.settings)
        self.assertTrue(manager.load(expected_root=root)['closed'])
        self.assertTrue(all(read(p)['closed'] for p in paths))
        self.provider.reset_mock()
        monitored.cleanup(self.settings)
        self.provider.assert_not_called()


if __name__ == '__main__':
    unittest.main()

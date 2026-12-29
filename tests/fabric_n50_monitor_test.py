"""Offline fleet meter, lease gating, cancellation and cleanup for pooled diagnostics."""
from pathlib import Path
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'benchmark'))
from bench import monitored
from bench.config import read
import alibaba_deployment as cloud
import alibaba_shared
import campaign_budget


GB = 10**9


class FabricBudgetImport(unittest.TestCase):
    def test_init_and_fabric_preview_with_real_authorization_binding(self):
        self.preview(50, (10,) * 5)

    def test_31_preview_with_real_authorization_binding(self):
        self.preview(31, (6, 7, 6, 6, 6))

    def test_31_preview_at_500_mbps(self):
        self.preview(31, (6, 7, 6, 6, 6), mbps=500)

    def preview(self, nodes, counts, mbps=1000):
        from bench import config
        import fabfile
        from shared_deployment_test import SharedController
        from run_sweep import plan_for
        fixture = SharedController()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        root = fixture.root
        loom = read(fixture.loom)
        loom['instances']['regions'] = list(cloud.REGIONAL_TRAFFIC_CNY)
        cloud.save(fixture.loom,loom)
        params = read(config.ROOT/f'benchmark/parameters.monitored-n{nodes}.example.json')
        params['node']['egress_mbps'] = mbps
        params['bench'].pop('refinement', None)
        auth = dict(plan_sha256=plan_for(params)['plan_sha256'], budget_fen=35000, monitored_budget=cloud.N50_POLICY)
        cloud.save(root/'auth.json', auth)
        digest = campaign_budget.digest(auth)
        ledger = campaign_budget.Ledger(root/'monitored-ledger.json')
        ledger.initialize(35000, digest)
        paths = []
        for count, (region, rate) in zip(counts, cloud.REGIONAL_TRAFFIC_CNY.items()):
            plan = dict(fixture.leases[0].plan, region=region, maximum_instances=count,
                        internet_max_bandwidth_out=mbps,
                        hourly_quote_cny=1.8, budget_cny=19, cost_margin_cny=.5,
                        shared_bandwidth=dict(eips_per_package=2, cny_per_gb=rate, traffic_budget_cny=51),
                        campaign_budget=dict(path=str(ledger.path), authorization_sha256=digest),
                        monitored_budget=cloud.N50_POLICY)
            paths.append(root/(region+'.json'))
            cloud.save(paths[-1], plan)
        files = config.initialize(root/'campaign', fixture.loom, paths, state_directory=root/'private')
        self.assertEqual(read(files['parameters']), params)
        settings = read(files['settings'])
        self.assertNotIn('bandwidth_test', settings['testbeds'][str(nodes)])
        with patch.object(monitored,'supervise',side_effect=AssertionError('no launch')), \
                patch.object(monitored,'direct_controller',side_effect=AssertionError('no network')), \
                patch.object(fabfile,'show') as show:
            fabfile.monitored.body(None, root/'auth.json', files['settings'], files['parameters'], check_only=True)
            self.assertEqual(show.call_args.args[0]['nodes'], nodes)
            self.assertEqual(show.call_args.args[0]['budget_fen'], 35000)
            if nodes == 50:
                self.assertEqual(params['bench']['rate'], [10000, 25000, 50000, 100000])
                self.assertNotIn('refinement', params['bench'])
                self.assertFalse(show.call_args.args[0]['bandwidth_probe'])
                self.assertEqual(show.call_args.args[0]['verification'], 'after_release')
            else:
                self.assertEqual(params['bench']['rate'], [2000])
                self.assertNotIn('refinement', params['bench'])
                self.assertEqual(settings['timeouts']['minimum_remaining_s'], 600)
            self.assertFalse(Path(files['state_directory']).exists())
            params['bench']['rate'] = [100, 200]
            with self.assertRaisesRegex(ValueError,'budget'):
                fabfile.monitored.body(None, root/'auth.json', files['settings'], params, check_only=True)


class FiftyHostMonitorTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.provider = self.enterContext(patch.object(cloud, 'Lease', side_effect=AssertionError('no SDK')))
        self.enterContext(patch.object(monitored, 'direct_controller', return_value='192.0.2.1/32'))
        self.ctx = self.enterContext(patch.object(monitored.multiprocessing, 'get_context')).return_value
        self.meter = self.enterContext(patch.object(monitored, 'TrafficWatch'))
        self.auth = dict(plan_sha256='c'*64, budget_fen=35000, monitored_budget=dict(stop_seconds=2400, stop_fen=33500))
        self.book = campaign_budget.Ledger(base/'ledger.json')
        self.digest = campaign_budget.digest(self.auth)
        self.book.initialize(35000, self.digest)
        self.paths, self.hosts = [], []
        self.plans = []
        for region, rate in cloud.REGIONAL_TRAFFIC_CNY.items():
            plan = dict(schema=1, profile='configured-evaluation-v1', maximum_instances=10, region=region,
                        instance_type='ecs.g9i.xlarge', system_disk_gib=200, settings='offline.json',
                        controller_cidr='192.0.2.1/32', user_authorization='test fixture only',
                        internet_charge_type=cloud.METER, internet_max_bandwidth_out=1000,
                        shared_bandwidth=dict(cny_per_gb=rate, eips_per_package=2, traffic_budget_cny=51),
                        budget_cny=19, hourly_quote_cny=1.8, lifetime_hours=1, cost_margin_cny=.5,
                        campaign_budget=dict(path=str(self.book.path), authorization_sha256=self.digest),
                        monitored_budget=self.auth['monitored_budget'])
            path = base/f'{region}.json'
            cloud.save(path, plan)
            self.paths.append(str(path))
            self.plans.append(plan)
            for _ in range(10):
                self.hosts.append(dict(replica=len(self.hosts), region=region))
        self.bed = dict(inventory=None, lease_plans=self.paths, overlay={'nodes': 50}, network_mode='observed-wan-v1')
        cfg = dict(testbeds={'50': self.bed}, keep_alive=False, ssh=dict(interface='eth0'),
                   resources=dict(cpus=[0, 1, 2, 3], memory_bytes=16*2**30))
        self.root = base/'state'
        self.settings = SimpleNamespace(root=self.root, data=cfg)
        self.bench = SimpleNamespace(validate=Mock(), settings=self.settings,
                                     plan=dict(plan_sha256=self.auth['plan_sha256'], config=dict(committees=[50])))
        self.enterContext(patch.object(monitored, 'Bench', return_value=self.bench))

    def test_eight_vcpu_changes_sku_and_cpu_binding_together(self):
        self.bench.plan['config']['host_vcpus'] = 8
        with self.assertRaises(ValueError):
            monitored.validate(self.bench, self.auth)
        for path, plan in zip(self.paths, self.plans):
            plan.update(instance_type='ecs.g9i.2xlarge', budget_cny=39, hourly_quote_cny=3.80)
            plan['shared_bandwidth']['traffic_budget_cny'] = 31
            cloud.save(path, plan)
        with self.assertRaises(ValueError):
            monitored.validate(self.bench, self.auth)
        self.settings.data['resources'] = dict(cpus=list(range(8)), memory_bytes=32*2**30)
        validated = monitored.validate(self.bench, self.auth)
        self.assertEqual(sum(map(cloud.reservation_fen, validated)), 35000)
        with self.assertRaises(ValueError):
            cloud.validate_plan(dict(self.plans[0], hourly_quote_cny=3.86))
        self.ctx.Process.assert_not_called()

    def test_exact_policy_ledger_and_no_standalone_launch(self):
        self.assertEqual(sum(map(cloud.reservation_fen, monitored.validate(self.bench, self.auth))), 35000)
        plan = self.plans[0]
        with self.assertRaisesRegex(ValueError, 'monitor'):
            cloud.require_monitor(plan)
        for change in [dict(maximum_instances=9), dict(hourly_quote_cny=1.851), dict(system_disk_gib=100),
                       dict(instance_type='ecs.g9i.2xlarge'), dict(lifetime_hours=2), dict(cost_margin_cny=.49),
                       dict(monitored_budget=dict(stop_fen=8500, stop_seconds=2400)),
                       dict(shared_bandwidth=dict(plan['shared_bandwidth'], traffic_budget_cny=1)),
                       dict(monitored_budget=dict(stop_fen=33500., stop_seconds=2400)),
                       dict(monitored_budget=dict(stop_fen=33501, stop_seconds=2400)),
                       dict(shared_bandwidth=dict(plan['shared_bandwidth'], eips_per_package=1)),
                       dict(shared_bandwidth=dict(plan['shared_bandwidth'], cny_per_gb=.49))]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                cloud.validate_plan(dict(plan, **change))
        ordinary = plan.copy()
        del ordinary['monitored_budget']
        with self.assertRaisesRegex(ValueError, 'full-rate'):
            cloud.validate_plan(ordinary)
        self.book.reserve('old', 2000, campaign_budget.digest(plan))
        with self.assertRaisesRegex(ValueError, 'single-use'):
            monitored.supervise('fixture', {}, self.auth)
        self.ctx.Process.assert_not_called()
        self.provider.assert_not_called()

    def test_reject_partial_or_replaced_fleet_and_budget(self):
        for obj, change in [(self.auth, dict(budget_fen=10000)), (self.auth, dict(budget_fen=35001)), (self.auth, dict(original_start_unix=1)),
                            (self.auth, dict(prior_setup_fen=500)), (self.auth, dict(plan_sha256='e'*64)),
                            (self.bed, dict(lease_plans=self.paths[:4] + self.paths[:1])),
                            (self.bed, dict(lease_plans=self.paths[:4])), (self.bed, dict(network_mode='controlled')),
                            (self.settings.data, dict(keep_alive=True))]:
            with self.subTest(change=change), patch.dict(obj, change), self.assertRaises(ValueError):
                monitored.supervise('fixture', {}, self.auth)
        self.ctx.Process.assert_not_called()

    def test_allocation_stops_on_lost_monitor_but_cleanup_still_runs(self):
        network = object.__new__(alibaba_shared.Network)
        network.plan = self.plans[0]
        network.state = {}
        network.lease = SimpleNamespace(vpc=Mock(return_value=dict(RequestId='example')))
        for action in ['AllocateEipAddress', 'CreateCommonBandwidthPackage']:
            record = {}
            with self.assertRaisesRegex(ValueError, 'monitor'):
                network._create(record, action)
            self.assertNotIn('create_token', record)
        for action in ['AssociateEipAddress', 'AddCommonBandwidthPackageIp', 'ModifyCommonBandwidthPackageIpBandwidth']:
            with self.assertRaisesRegex(ValueError, 'monitor'):
                network._call(action)
        network.lease.vpc.assert_not_called()
        network._call('DeleteCommonBandwidthPackage')
        network.lease.vpc.assert_called_once_with('DeleteCommonBandwidthPackage')

    def row(self, seq, n, rx=0, tx=0, second=None):
        return dict(sequence=seq, hosts=[dict(h, rx_bytes=rx, tx_bytes=tx) for h in self.hosts[:n]],
                    started_ns=seq*GB-1, monotonic_ns=seq*GB, unix_ns=(second or seq)*GB, total_bytes=n*(rx+tx))

    def test_combined_compute_and_traffic_priced_per_host_with_hour_boundary(self):
        meter = monitored.FleetCost(self.plans)
        self.assertEqual(meter.status(0)['compute_fen'], 300)
        self.assertEqual(meter.status(1800)['compute_fen'], 4500)
        meter.record(self.row(1, 50, second=3598), 50)
        meter.record(self.row(2, 50, GB, GB, second=3599), 50)
        status = meter.status(1800)
        self.assertEqual(status['total_bytes'], 100 * GB)
        self.assertEqual(sum(status['estimated_bytes_by_region'].values()), 50*GB)
        self.assertEqual(status['traffic_fen'], 3250)
        self.assertEqual(status['estimated_fen'], 7750)
        meter.record(self.row(3, 50, 2*GB, 2*GB, second=3601), 50)
        self.assertEqual(meter.status(1802)['traffic_fen'], 9750)
        self.assertTrue(meter.status(1802)['includes_private'])

    def test_worker_reads_a_new_complete_poll_after_each_boundary(self):
        meter = monitored.FleetCost(self.plans)
        meter.record(self.row(1, 50), 50)
        stale = meter.status(200)
        meter.record(self.row(2, 50, GB), 50)
        fresh = meter.status(201)
        with patch.object(monitored, 'read', side_effect=[stale, fresh]), \
                patch.object(time, 'monotonic_ns', side_effect=[GB, GB, GB, 2*GB, 2*GB]), \
                patch.object(time, 'sleep'):
            sample = monitored.refinement_sample(self.root, lambda: True)
        self.assertEqual(sample, dict(sequence=2, elapsed_ms=201000, estimated_fen=fresh['estimated_fen']))
        for update in [dict(metered_hosts=49), dict(estimated_fen=5), dict(includes_private=False)]:
            with patch.object(monitored, 'read', return_value=dict(fresh, **update)), \
                    self.assertRaisesRegex(RuntimeError, 'invalid'):
                monitored.refinement_sample(self.root, lambda: True)
        with patch.object(time, 'monotonic_ns', side_effect=[GB, 12*GB]), self.assertRaises(TimeoutError):
            monitored.refinement_sample(self.root, lambda: True)

    def test_late_sample_charged_but_requires_timely_refresh_before_dispatch(self):
        meter = monitored.FleetCost(self.plans)
        meter.record(dict(self.row(1, 50, GB), delayed_replica=0), 50)
        slow = meter.status(200)
        self.assertGreater(slow['traffic_fen'], 0)
        meter.record(self.row(2, 50, GB), 50)
        fresh = meter.status(201)
        self.assertEqual(fresh['traffic_fen'], slow['traffic_fen'])
        with patch.object(monitored, 'read', side_effect=[slow, fresh]), \
                patch.object(time, 'monotonic_ns', side_effect=[0, GB, GB, 5*GB, 5*GB]), \
                patch.object(time, 'sleep'):
            self.assertEqual(monitored.refinement_sample(self.root, lambda: True)['sequence'], 2)

    def test_changing_direction_never_nets_or_repeatedly_rounds(self):
        meter = monitored.FleetCost(self.plans)
        meter.record(self.row(1, 10, GB, GB), 10)
        for i in range(2, 102):
            meter.record(self.row(i, 10, GB+i//2, GB+(i-1)//2), 10)
        self.assertEqual(meter.status(200)['traffic_fen'], 1001)
        with self.assertRaisesRegex(RuntimeError, 'incomplete'):
            meter.record(self.row(102, 9), 10)

    def test_equal_limit_and_deadline_both_stop(self):
        monitored.check(cloud.N50_POLICY, 2399.9, dict(estimated_fen=33499))
        with self.assertRaisesRegex(RuntimeError, 'combined'):
            monitored.check(cloud.N50_POLICY, 100, dict(estimated_fen=33500))
        with self.assertRaises(TimeoutError):
            monitored.check(cloud.N50_POLICY, 2400, dict(estimated_fen=5000))

    def worker(self, fail_at=None, *, late_auth=False):
        paths = []
        for i, plan in enumerate(self.plans):
            p = self.root/f'lease-{i}.json'
            cloud.save(p, dict(plan=plan, run_id=str(i)))
            paths.append(p)
        accepted = []
        cancel = threading.Event()
        def acknowledge(timeout):
            self.assertLessEqual(timeout, .1)
            n = len(read(self.root/'meter-hosts.json'))
            if n == fail_at:
                cancel.set()
                return False
            accepted.append(n)
            return True

        def acquire(manager):
            for i in range(0, 50, 10):
                self.assertEqual(i, accepted[-1] if accepted else 0)
                cloud.require_monitor(self.plans[i//10])
                if late_auth and i+10 == fail_at:
                    cancel.set()
                manager._authenticated_region(self.hosts[i:i+10], 'known', i)
            manager._overlay(self.hosts, self.plans)

        def run(name, log_sample_hosts):
            self.assertEqual((name, log_sample_hosts), ('sweep', 1))
            self.assertTrue(callable(self.bench.refinement_meter))
            manager = self.bench.manager_factory(self.settings, 50)
            manager.record = dict(leases=paths)
            manager._acquire()
            return dict(status='complete')

        self.bench.plan['config']['refinement'] = dict(max_points=2)
        self.bench.remote = run
        gate = Mock()
        gate.wait.side_effect = acknowledge
        start = time.monotonic(), time.time()
        with patch.object(monitored.os, 'setsid'), patch.object(monitored.threading, 'Thread'), \
                patch.object(monitored.multiprocessing, 'parent_process'), \
                patch.object(monitored.InstanceManager, '_acquire', acquire), \
                patch.object(monitored.InstanceManager, '_hosts', lambda _, rows, *_args: rows), \
                patch.object(monitored.InstanceManager, '_overlay') as overlay:
            args = ('unused', {}, self.auth, start, SimpleNamespace(value=start[0]), gate,
                    threading.Event(), cancel, monitored._binding(self.bench, self.plans))
            if fail_at:
                with self.assertRaisesRegex(TimeoutError, 'meter'):
                    monitored._worker(*args)
                overlay.assert_not_called()
            else:
                monitored._worker(*args)
                overlay.assert_called_once()
                self.assertEqual(read(self.root/'outcome.json')['status'], 'complete')
        self.assertEqual(accepted, list(range(10, fail_at or 51, 10)))
        self.assertEqual(len({read(p)['expires_at'] for p in paths}), 1)
        self.assertIsNone(cloud.budget_monitor.get())
        self.provider.assert_not_called()

    def test_worker_waits_for_every_pinned_region_before_overlay(self):
        self.worker()

    def test_worker_losing_the_third_gate_never_reaches_overlay(self):
        self.worker(fail_at=30)

    def test_late_authentication_does_not_request_an_ack_after_stop(self):
        self.worker(fail_at=50, late_auth=True)
        self.assertEqual(len(read(self.root/'meter-hosts.json')), 40)

    def simulate(self, samples, error, pattern, *, elapsed=200):
        metered, teardown, cancel = (Mock() for _ in range(3))
        teardown.is_set.return_value = False
        self.ctx.Event.side_effect = [metered, teardown, cancel]
        worker = self.ctx.Process.return_value
        worker.exitcode = 1
        nodes = len(self.hosts)
        from itertools import accumulate
        ends = list(accumulate(plan['maximum_instances'] for plan in self.plans))
        worker.start.side_effect = lambda: cloud.save(self.root/'meter-hosts.json', self.hosts[:ends[0]])
        worker.is_alive.side_effect = [True]*max(len(samples), 1) + [False]
        meter = self.meter.return_value.__enter__.return_value
        meter.poll.side_effect = samples
        def append_region():
            if metered.set.call_count < len(ends):
                n = ends[metered.set.call_count]
                cloud.save(self.root/'meter-hosts.json', self.hosts[:n])
        metered.set.side_effect = append_region
        with patch.object(monitored, '_elapsed', side_effect=lambda _: elapsed() if callable(elapsed) else elapsed), \
                patch.object(monitored, 'cleanup') as cleanup, self.assertRaisesRegex(error, pattern):
            monitored.supervise('fixture', {}, self.auth)
        self.assertAlmostEqual(read(self.root/'start.json')['hourly_cny'], nodes*1.8)
        self.assertEqual(read(self.root/'stop.json')['reason'], error.__name__)
        worker.start.assert_called_once()
        cancel.set.assert_called_once()
        cleanup.assert_called_once_with(self.settings, nodes=nodes)
        self.provider.assert_not_called()
        return metered, meter

    def switch_to_31(self):
        self.bed['overlay']['nodes'] = 31
        self.settings.data['testbeds'] = {'31': self.bed}
        self.bench.plan['config']['committees'] = [31]
        self.hosts.clear()
        for plan, path, count in zip(self.plans, self.paths, (7, 6, 6, 6, 6)):
            plan.update(maximum_instances=count)
            cloud.save(Path(path), plan)
            for _ in range(count):
                self.hosts.append(dict(replica=len(self.hosts), region=plan['region']))

    def test_uneven_enrollment_and_31_host_cleanup(self):
        self.switch_to_31()
        rows = [self.row(i, n, GB, GB) for i, n in enumerate((7, 13, 19, 25, 31), 1)]
        gate, _ = self.simulate(rows + [TimeoutError('lost')], TimeoutError, 'lost')
        self.assertEqual(gate.set.call_count, 5)
        last = read(self.root/'spend.json')
        self.assertEqual(last['metered_hosts'], 31)
        # Each host's first sample charges both directions.
        self.assertEqual(last['traffic_fen'], 4000)

    def test_31_reject_mixed_layout_and_unmetered_refinement(self):
        self.switch_to_31()
        self.bench.plan['config']['refinement'] = dict(max_points=1)
        with self.assertRaisesRegex(ValueError, 'refinement'):
            monitored.validate(self.bench, self.auth)
        del self.bench.plan['config']['refinement']
        cloud.save(Path(self.paths[1]), dict(self.plans[1], maximum_instances=10))
        with self.assertRaisesRegex(ValueError, 'balanced'):
            monitored.validate(self.bench, self.auth)

    def test_delayed_reply_that_crosses_stop_charged_before_another_poll(self):
        rows = [self.row(i, i * 10) for i in range(1, 6)]
        rows.append(dict(self.row(6, 50, 20 * GB), delayed_replica=13))
        gate, meter = self.simulate(rows, RuntimeError, 'combined')
        self.assertEqual(gate.set.call_count, 5)
        self.assertEqual(meter.poll.call_count, 6)
        final = read(self.root/'spend.json')
        self.assertEqual(final['delayed_replica'], 13)
        self.assertGreater(final['estimated_fen'], 33500)
        self.assertEqual(read(self.root/'stop.json')['limit'], 'stop_fen')

    def test_early_region_over_limit_prevents_second_region(self):
        gate, meter = self.simulate([self.row(1, 10, 66*GB)], RuntimeError, 'combined')
        gate.set.assert_not_called()
        meter.extend.assert_not_called()
        self.assertEqual(read(self.root/'spend.json')['estimated_fen'], 33500)
        self.assertEqual(read(self.root/'stop.json')['limit'], 'stop_fen')

    def test_replacement_needs_own_authorization_and_reserves_prior_setup(self):
        extra = dict(prior_setup_fen=2500, prior_teardown_sha256='a'*64,
                     replacement_authorization=True)
        self.auth.update(extra)
        digest = campaign_budget.digest(self.auth)
        replacement = campaign_budget.Ledger(self.root.parent/'separate-ledger.json')
        replacement.initialize(35000, digest)
        for path, plan in zip(self.paths, self.plans):
            plan['campaign_budget'] = dict(path=str(replacement.path), authorization_sha256=digest)
            cloud.save(path, plan)
        for change in (dict(replacement_authorization=False), dict(prior_setup_fen=-1),
                       dict(prior_setup_fen=33200), dict(prior_teardown_sha256='missing')):
            with patch.dict(self.auth, change), self.assertRaises(ValueError):
                monitored.validate(self.bench, self.auth)
        # 10 hosts at 61 GB each cost 30,500 fen at the first region's
        # rate. Compute at 200 s costs 500 fen. Prior setup brings it to 33500.
        gate, _ = self.simulate([self.row(1, 10, 61*GB)], RuntimeError, 'combined')
        gate.set.assert_not_called()
        self.assertEqual(read(self.root/'start.json')['prior_setup_fen'], 2500)
        self.assertEqual(read(self.root/'spend.json')['estimated_fen'], 33500)
        self.assertEqual(read(self.root/'stop.json')['limit'], 'stop_fen')
        self.assertEqual(read(self.root/'end.json')['estimate_through_last_sample']['prior_setup_fen'], 2500)

    def test_refinements_must_include_exact_setup_reserve(self):
        meter = monitored.FleetCost(self.plans, 2500)
        meter.record(self.row(1, 50), 50)
        status = meter.status(200)
        with patch.object(monitored, 'read', return_value=status), \
                patch.object(time, 'monotonic_ns', side_effect=[1, 2, GB]):
            sample = monitored.refinement_sample(self.root, lambda: True, 2500)
            self.assertEqual(sample['estimated_fen'], 3000)
        with patch.object(monitored, 'read', return_value=status), self.assertRaisesRegex(RuntimeError, 'invalid'):
            monitored.refinement_sample(self.root, lambda: True, 0)

    def test_setup_timeout_prevents_network_access(self):
        gate, meter = self.simulate([], TimeoutError, 'setup', elapsed=monitored.SETUP_LIMIT_S)
        gate.set.assert_not_called()
        meter.poll.assert_not_called()

    def test_last_sample_crossing_deadline_is_a_setup_stop(self):
        # The fifth SSH group has been added but has no accepted sample.
        times = iter([602.737]*9)
        samples = [self.row(i, i*10) for i in range(1, 6)]
        gate, meter = self.simulate(samples, TimeoutError, 'setup',
                                    elapsed=lambda: next(times, monitored.SETUP_LIMIT_S))
        self.assertEqual(gate.set.call_count, 4)
        self.assertEqual(meter.poll.call_count, 5)
        self.assertEqual(read(self.root/'stop.json')['limit'], 'setup')

    def test_observed_late_seoul_join_still_requires_full_meter(self):
        samples = [self.row(i, i*10) for i in range(1, 6)] + [TimeoutError('stale')]
        gate, meter = self.simulate(samples, TimeoutError, 'stale', elapsed=602.737)
        self.assertEqual(gate.set.call_count, 5)
        self.assertNotIn('limit', read(self.root/'stop.json'))

    def test_partial_region_telemetry_fails_and_retains_last_good_sample(self):
        gate, _ = self.simulate([self.row(1, 10), self.row(2, 19)], RuntimeError, 'incomplete')
        gate.set.assert_called_once()
        self.assertEqual(read(self.root/'spend.json')['metered_hosts'], 10)

    def test_meter_disappears_after_all_five_regions_admitted(self):
        rows = [self.row(i, i*10) for i in range(1, 6)] + [TimeoutError('stale')]
        gate, meter = self.simulate(rows, TimeoutError, 'stale')
        self.assertEqual(gate.set.call_count, 5)
        self.assertEqual(meter.extend.call_count, 4)
        self.assertEqual(meter.max_gap_s, 5)
        self.assertEqual(meter.single_late_s, 2)
        self.assertEqual(read(self.root/'spend.json')['metered_hosts'], 50)
        self.assertTrue(read(self.root/'end.json')['cleanup_traffic_unobserved'])

    def test_interruption_during_setup_still_targets_exact_50_host_cleanup(self):
        self.simulate([KeyboardInterrupt('interrupted')], KeyboardInterrupt, 'interrupted')

    def test_never_targets_a_foreign_testbed_during_recovery(self):
        manager = monitored.InstanceManager(self.settings, 50)
        root = manager.base/'target'
        cloud.save(manager.pointer, dict(directory=str(root)))
        cloud.save(root/'testbed.json', dict(schema=1, closed=False, leases=[]))
        cloud.save(self.root/'runs/sweep/fleet-identities/4.json', dict(directory=str(root)))
        with self.assertRaisesRegex(RuntimeError, 'identity'):
            monitored.cleanup(self.settings, 50)
        cloud.save(self.root/'runs/sweep/fleet-identities/50.json', dict(directory=str(manager.base/'other')))
        with self.assertRaisesRegex(ValueError, 'replaced'):
            monitored.cleanup(self.settings, 50)
        self.provider.assert_not_called()


if __name__ == '__main__':
    unittest.main()

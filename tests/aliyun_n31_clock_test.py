"""Offline 31-host supervisor clock tests with simulated regions and NICs."""
from unittest.mock import patch
import unittest

import fabric_n50_monitor_test as fixtures
from alibaba_shared_test import FakeLease
from bench import fleet_python, monitored
from bench.config import read
import alibaba_deployment as cloud
import alibaba_shared
import campaign_budget


class ExtendedMonitor(unittest.TestCase):
    def setUp(self):
        f = self.fleet = fixtures.FiftyHostMonitorTest()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.switch_to_31()
        f.settings.data['timeouts'] = dict(minimum_remaining_s=600)
        f.auth['monitored_budget'] = dict(stop_fen=33500, stop_seconds=3300)
        digest = campaign_budget.digest(f.auth)
        book = campaign_budget.Ledger(f.root.parent/'extended-ledger.json')
        book.initialize(35000, digest)
        for plan, path in zip(f.plans, f.paths):
            plan.update(monitored_budget=f.auth['monitored_budget'],
                        campaign_budget=dict(path=str(book.path), authorization_sha256=digest))
            cloud.save(path, plan)

    def test_live_meter_crosses_forty_minutes_stops_at_fifty_five_and_cleans_up(self):
        f = self.fleet
        # Five pairs of pre/post-poll setup readings, then the last full
        # accepted poll and a deadline check before the next poll.
        clock = iter([200] * 10 + [2400, 3299.999])
        rows = [f.row(i, n) for i, n in enumerate((7, 13, 19, 25, 31, 31, 31), 1)]
        gate, meter = f.simulate(rows, TimeoutError, 'deadline', elapsed=lambda: next(clock, 3300))
        self.assertEqual(gate.set.call_count, 5)
        self.assertEqual(meter.poll.call_count, 6)
        self.assertEqual(read(f.root/'spend.json')['elapsed_ms'], 3299999)
        self.assertEqual(read(f.root/'stop.json')['limit'], 'stop_seconds')
        self.assertEqual(read(f.root/'start.json')['policy'], cloud.N31_EXTENDED_POLICY)
        with self.assertRaises(TimeoutError):
            monitored.check(cloud.N50_POLICY, 2400)

    def test_combined_stop_keeps_priority_over_extra_time(self):
        f = self.fleet
        # At 200 s the 31-host fixture charges 310 fen compute. A first
        # region with 7 x 95 GB at 50 fen/GB exhausts the combined stop.
        gate, meter = f.simulate([f.row(1, 7, 95 * fixtures.GB)], RuntimeError, 'combined')
        gate.set.assert_not_called()
        meter.extend.assert_not_called()
        self.assertEqual(read(f.root/'stop.json')['limit'], 'stop_fen')

    def test_setup_limit_stays_at_fifteen_minutes(self):
        f = self.fleet
        gate, meter = f.simulate([], TimeoutError, 'setup', elapsed=900)
        gate.set.assert_not_called()
        meter.poll.assert_not_called()

    def test_opt_in_requires_fresh_binding_balanced_regions_and_lease_guard(self):
        f = self.fleet
        plans = monitored.validate(f.bench, f.auth)
        self.assertEqual(sum(map(cloud.reservation_fen, plans)), 35000)
        for obj, change in [
            (f.settings.data['timeouts'], dict(minimum_remaining_s=599)),
            (f.auth, dict(monitored_budget=cloud.N50_POLICY)),
            (f.bed, dict(lease_plans=f.paths[:-1])),
            (f.bed, dict(lease_plans=f.paths[:-1] + [f.paths[1]])),
            (f.auth, dict(budget_fen=35001)),
        ]:
            with self.subTest(change=change), patch.dict(obj, change), self.assertRaises(ValueError):
                monitored.validate(f.bench, f.auth)
        for change in [
            dict(maximum_instances=6),  # 30 across the five regions
            dict(monitored_budget=cloud.N50_POLICY),
            dict(campaign_budget=dict(path=str(f.book.path), authorization_sha256=f.digest)),
        ]:
            cloud.save(f.paths[0], dict(plans[0], **change))
            with self.subTest(change=change), self.assertRaises(ValueError):
                monitored.validate(f.bench, f.auth)
        f.ctx.Process.assert_not_called()
        f.provider.assert_not_called()

    def test_no_other_lease_sizes_durations_or_thresholds(self):
        plan = self.fleet.plans[0]
        self.assertFalse(cloud.pooled_policy(cloud.N31_EXTENDED_POLICY, 50))
        self.assertFalse(cloud.pooled_policy(cloud.N31_EXTENDED_POLICY, 4))
        for change in [dict(maximum_instances=10), dict(maximum_instances=1), dict(lifetime_hours=2),
                       dict(monitored_budget=dict(stop_fen=33500, stop_seconds=3301)),
                       dict(monitored_budget=dict(stop_fen=33501, stop_seconds=3300)),
                       dict(monitored_budget=dict(stop_fen=33500, stop_seconds=3300.0))]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                cloud.validate_plan(dict(plan, **change))
        with self.assertRaisesRegex(ValueError, 'live traffic'):
            cloud.require_monitor(plan)

    def test_pooled_python_alignment_and_package_setup_still_apply(self):
        f = self.fleet
        self.assertTrue(fleet_python.requires_alignment(31, iter(f.plans)))
        mixed = f.plans[1:] + [dict(f.plans[0], monitored_budget=cloud.N50_POLICY)]
        with self.assertRaises(ValueError):
            fleet_python.requires_alignment(31, mixed)
        lease = FakeLease(f.root.parent/'fake-region.json', n=7)
        lease.plan.update(monitored_budget=cloud.N31_EXTENDED_POLICY)
        token = cloud.budget_monitor.set(lambda plan: plan == lease.plan)
        self.addCleanup(cloud.budget_monitor.reset, token)
        with patch.object(alibaba_shared.time, 'sleep'):
            alibaba_shared.Network(lease).ensure(lease._refresh())
        changes = [action for action, _ in lease.calls if not action.startswith('Describe')]
        create = 'CreateCommonBandwidthPackage'
        second = changes.index(create, 1)
        self.assertEqual(changes[:second].count('ModifyCommonBandwidthPackageIpBandwidth'), 2)
        self.assertEqual(changes[second:second + 3], [create] * 3)

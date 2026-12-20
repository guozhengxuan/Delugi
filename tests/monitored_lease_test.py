"""Offline lease-policy tests. No credentials, SDK construction or cloud calls."""
from contextlib import contextmanager
from contextvars import Context
from datetime import timedelta
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import alibaba_deployment as cloud


@contextmanager
def monitor(callback):
    token = cloud.budget_monitor.set(callback)
    try:
        yield
    finally:
        cloud.budget_monitor.reset(token)


class MonitoredLeaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.plan = dict(
            schema=1, profile='configured-evaluation-v1', region='ap-northeast-2',
            maximum_instances=1, instance_type='ecs.g9i.xlarge', system_disk_gib=200,
            controller_cidr='192.0.2.8/32', settings='unused', user_authorization='offline fixture',
            internet_charge_type=cloud.METER, internet_max_bandwidth_out=1000,
            shared_bandwidth=dict(eips_per_package=1, cny_per_gb=.8, traffic_budget_cny=9.5),
            monitored_budget=dict(stop_bytes=30_000_000_000, stop_seconds=3300),
            lifetime_hours=1, budget_cny=3, hourly_quote_cny=1, cost_margin_cny=.5,
            campaign_budget=dict(path=str(root / 'budget.json'), authorization_sha256='a' * 64))
        self.lease = lease = object.__new__(cloud.Lease)
        lease.path, lease.plan = root / 'lease.json', self.plan
        cloud.save(lease.path, dict(plan=self.plan, run_id='offline', batches=[],
                                    expires_at=(cloud.utcnow() + timedelta(hours=1)).isoformat()))
        for name in ('_refresh', '_verify_fresh_price', '_reserve_campaign', 'call', 'vpc'):
            setattr(lease, name, Mock(side_effect=AssertionError(f'unexpected {name}')))
        quota = patch('alibaba_bandwidth_quotas.inspect', return_value={'passed': True})
        self.quota = quota.start()
        self.addCleanup(quota.stop)

    def with_network(self, **changes):
        return dict(self.plan, shared_bandwidth=dict(self.plan['shared_bandwidth'], **changes))

    def test_regional_reservations_and_ordinary_full_rate_rule(self):
        total = 0
        for region, rate in [('eu-west-1', .5), ('eu-central-1', .5),
                             ('ap-southeast-1', .75), ('ap-northeast-2', .8)]:
            plan = dict(self.with_network(cny_per_gb=rate), region=region)
            total += cloud.reservation_fen(cloud.validate_plan(plan))
        self.assertEqual(total, 5000)
        ordinary = self.with_network(traffic_budget_cny=360)
        del ordinary['monitored_budget']
        self.assertEqual(cloud.reservation_fen(cloud.validate_plan(ordinary)), 36300)
        with monitor(Mock(side_effect=AssertionError('ordinary plan queried monitor'))):
            self.assertIsNone(cloud.require_monitor(ordinary))
        ordinary['shared_bandwidth']['traffic_budget_cny'] = 9.5
        with self.assertRaisesRegex(ValueError, 'full-rate'):
            cloud.validate_plan(ordinary)

    def test_policy_is_exact_and_integer_only(self):
        policy = self.plan['monitored_budget']
        for bad in (None, False, [], {}, {'stop_bytes': 30_000_000_000},
                    dict(policy, extra=1), dict(policy, stop_bytes=30_000_000_001),
                    dict(policy, stop_bytes=30_000_000_000.0), dict(policy, stop_seconds=3300.0),
                    dict(policy, stop_seconds=3301), dict(policy, stop_seconds='3300')):
            with self.subTest(policy=bad), self.assertRaises(ValueError):
                cloud.validate_plan(dict(self.plan, monitored_budget=bad))

    def test_policy_limited_to_reviewed_meter_and_lease(self):
        fixed = dict(self.plan, internet_charge_type='PayByBandwidth', internet_max_bandwidth_out=100)
        del fixed['shared_bandwidth']
        for bad in (fixed, dict(self.plan, profile='wan-n4-verification-v1'),
                    dict(self.plan, maximum_instances=2), dict(self.plan, lifetime_hours=2),
                    dict(self.plan, lifetime_hours=.5), dict(self.plan, internet_max_bandwidth_out=999),
                    self.with_network(eips_per_package=2), self.with_network(cny_per_gb=.79),
                    self.with_network(cny_per_gb=.81), self.with_network(traffic_budget_cny=8.24)):
            with self.subTest(plan=bad), self.assertRaises(ValueError):
                cloud.validate_plan(bad)

    def test_context_requires_live_exact_true_each_time(self):
        check = Mock(side_effect=[True, False, None, 1, 'yes'])
        with monitor(check):
            cloud.require_monitor(self.plan)
            with self.assertRaisesRegex(ValueError, 'monitor'):
                Context().run(cloud.require_monitor, self.plan)
            for _ in range(4):
                with self.assertRaisesRegex(ValueError, 'monitor'):
                    cloud.require_monitor(self.plan)
        self.assertEqual(check.call_count, 5)
        check.assert_called_with(self.plan)
        with monitor(Mock(side_effect=TimeoutError('monitor lost'))), self.assertRaises(TimeoutError):
            cloud.require_monitor(self.plan)

    def test_launch_and_network_attachment_guarded_before_cloud_access(self):
        saved = self.lease.path.read_bytes()
        for action, args in ((self.lease.launch, (1,)), (self.lease.attach_network, ())):
            for check in (None, Mock(return_value=False)):
                with self.subTest(action=action.__name__, check=check), monitor(check):
                    with self.assertRaisesRegex(ValueError, 'monitor'):
                        action(*args)
                    if check is not None:
                        check.assert_called_once_with(self.plan)
                    self.assertEqual(self.lease.path.read_bytes(), saved)
        self.quota.assert_not_called()

    def test_launch_rechecks_after_preflight_before_reservation(self):
        self.lease._verify_fresh_price = Mock()
        check = Mock(side_effect=[True, False])
        with monitor(check), self.assertRaisesRegex(ValueError, 'monitor'):
            self.lease.launch(1)
        self.quota.assert_called_once()
        self.lease._verify_fresh_price.assert_called_once()
        self.lease._reserve_campaign.assert_not_called()
        self.assertEqual(check.call_count, 2)

    def test_monitored_lease_cannot_restart_even_with_healthy_monitor(self):
        for callback in (None, lambda plan: True):
            with monitor(callback), self.assertRaisesRegex(ValueError, 'restart'):
                self.lease.start()


if __name__ == '__main__':
    unittest.main()

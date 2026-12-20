"""Exercise the real Fabric lifecycle and saved pointers with no provider or SSH."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'benchmark'))
from bench import config, instance, remote
import alibaba_deployment as cloud


class Ownership(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.filename = self.root / 'settings.json'
        data = config.read(ROOT / 'benchmark/settings.example.json')
        data.update(keep_alive=False, testbeds={})
        for n in (4, 10, 50):
            lease = self.root / f'plan-{n}.json'
            cloud.save(lease, dict(
                schema=1, profile='configured-evaluation-v1', maximum_instances=n,
                budget_cny=200, lifetime_hours=1, hourly_quote_cny=2, cost_margin_cny=5,
                controller_cidr='192.0.2.9/32', instance_type='ecs.g9i.xlarge', system_disk_gib=200,
                internet_charge_type='PayByBandwidth', internet_max_bandwidth_out=100,
                campaign_budget={'path': str(self.root / 'ledger'), 'authorization_sha256': 'a'*64},
                user_authorization='offline fixture'))
            data['testbeds'][str(n)] = dict(inventory=None, lease_plans=[str(lease)],
                                            network_mode='observed-wan-v1', overlay=None)
        cloud.save(self.filename, data)
        self.settings = config.Settings(self.filename)
        cloud.save(self.settings.data['artifacts'], {})
        self.provider = self.enterContext(patch.object(cloud, 'Lease'))
        self.provider.return_value.destroy.return_value = {'closed': True}
        self.provider.return_value.refresh.return_value = []
        self.enterContext(patch.object(instance.prep, 'Connection', side_effect=AssertionError('no SSH')))
        self.acquire = self.enterContext(patch.object(instance.InstanceManager, '_acquire',
                                                       autospec=True, side_effect=self.ready))
        self.publish = self.enterContext(patch.object(remote.Backend, 'publish', return_value='published'))

    @staticmethod
    def ready(manager):
        inventory = {'hosts': []}
        cloud.save(manager.root / 'inventory.json', inventory)
        manager.record.update(status='ready', expires_at='2099-01-01T00:00:00Z')
        manager.save()
        return inventory

    def bench(self, *sizes):
        plan = {'config': {'committees': list(sizes), 'protocols': ['raptr']}}
        with patch.object(config.Settings, 'plan', return_value=(plan, [])):
            bench = remote.Bench(self.filename, {'bench': {'nodes': list(sizes)}})
        bench.validate = Mock(return_value={})
        return bench

    def manager(self, n):
        return instance.InstanceManager(self.settings, n)

    def backend(self):
        auth = {'kind': 'delugi-fabric-run-v1', 'catalog': self.settings.data['artifacts']}
        return remote.Backend(self.settings, auth, self.root / 'run')

    def test_refused_live_testbed_survives_install_and_remote_finally(self):
        old = self.manager(4)
        old.create()
        for change, message in ((dict(identity='changed'), 'settings changed'),
                                (dict(identity=old.identity(), expires_at='2000-01-01T00:00:00Z'), 'near expiry')):
            old.record.update(change)
            old.save()
            with self.assertRaisesRegex(ValueError, message):
                self.bench(4).install()
            backend = self.backend()
            with self.assertRaisesRegex(ValueError, message):
                backend.acquire(4)
            self.assertEqual(backend.release(4), {'status': 'unbound'})
            self.assertFalse(old.load()['closed'])
        self.provider.assert_not_called()
        self.publish.assert_not_called()

    def test_failed_publication_rolls_back_only_newly_created_fleets(self):
        self.assertEqual(self.bench(10).install()['status'], 'installed')
        self.publish.side_effect = ['ok', 'ok', RuntimeError('failed publication')]
        with self.assertRaisesRegex(RuntimeError, 'failed publication'):
            self.bench(4, 10, 50).install()
        self.assertFalse(self.manager(10).load()['closed'])
        for n in (4, 50):
            self.assertTrue(self.manager(n).load()['closed'])
        self.assertEqual(self.provider.return_value.destroy.call_count, 2)

    def test_failed_second_create_releases_both_new_fleets_once(self):
        def partial(manager):
            if manager.nodes == 10:
                raise RuntimeError('partial acquisition')
            return self.ready(manager)
        self.acquire.side_effect = partial
        with self.assertRaisesRegex(RuntimeError, 'partial acquisition'):
            self.bench(4, 10).lifecycle('create')
        self.assertEqual(self.provider.return_value.destroy.call_count, 2)
        for n in (4, 10):
            self.assertTrue(self.manager(n).load()['closed'])

    def test_resumed_setup_does_not_own_the_existing_fleet(self):
        manager = self.manager(4)
        manager.create()
        manager.record.update(status='preparing')
        manager.save()
        self.acquire.side_effect = RuntimeError('recovery failed')
        with self.assertRaisesRegex(RuntimeError, 'recovery failed'):
            manager.create()
        self.provider.assert_not_called()
        self.assertFalse(manager.load()['closed'])

    def test_replacement_survives_failed_install_and_other_cleanup_continues(self):
        def replace(n, protocol):
            if n == 10:
                manager = self.manager(n)
                new = manager.base / 'replacement'
                cloud.save(new / 'testbed.json', manager.load())
                cloud.save(manager.pointer, {'directory': str(new)})
                raise RuntimeError('failed publication')
        self.publish.side_effect = replace
        with self.assertRaisesRegex(RuntimeError, 'cleanup pending.*10') as error:
            self.bench(4, 10).install()
        self.assertEqual(str(error.exception.__cause__), 'failed publication')
        self.assertTrue(self.manager(4).load()['closed'])
        self.assertFalse(self.manager(10).load()['closed'])
        self.provider.return_value.destroy.assert_called_once()

    def test_fixed_bandwidth_recovery_binds_the_original_testbed(self):
        backend = self.backend()
        backend.acquire(4)
        manager = backend.managers[4]
        self.assertEqual(config.read(backend._run_binding(4))['directory'], str(manager.root))
        other = manager.base / 'replacement'
        cloud.save(other / 'testbed.json', manager.record)
        cloud.save(manager.pointer, {'directory': str(other)})
        with self.assertRaisesRegex(ValueError, 'replaced'):
            self.backend().release(4)
        self.provider.assert_not_called()

    def test_retention_cannot_follow_a_replacement_or_hide_a_missing_pointer(self):
        self.settings.data['keep_alive'] = True
        backend = self.backend()
        backend.acquire(4)
        manager = backend.managers[4]
        self.assertEqual(backend.release(4)['status'], 'retained')
        manager.pointer.unlink()
        with self.assertRaisesRegex(ValueError, 'lost'):
            backend.release(4)
        other = manager.base / 'replacement'
        cloud.save(other / 'testbed.json', manager.record)
        cloud.save(manager.pointer, {'directory': str(other)})
        with self.assertRaisesRegex(ValueError, 'replaced'):
            backend.release(4)
        self.provider.assert_not_called()

    def test_selection_includes_historical_testbeds_and_never_expands(self):
        self.bench(4, 10, 50).lifecycle('create')
        data = config.read(self.filename)
        del data['testbeds']['10']
        cloud.save(self.filename, data)
        for action in ('info', 'stop', 'start', 'destroy'):
            self.assertEqual(list(remote.manage(self.filename, action, nodes=[10])), ['10'])
        self.assertTrue(self.manager(10).load()['closed'])
        for n in (4, 50):
            self.assertEqual(self.manager(n).load()['status'], 'ready')
        self.assertEqual(list(remote.manage(self.filename, 'info')), ['4', '10', '50'])
        self.provider.return_value.destroy.assert_called_once()

    def test_selects_new_and_historical_sizes_without_reading_workload(self):
        saved = self.manager(7)
        prior = saved.base / 'old'
        cloud.save(prior / 'testbed.json', dict(schema=1, leases=[], closed=False))
        cloud.save(saved.pointer, {'directory': str(prior)})
        self.assertEqual(list(remote.manage(self.filename, 'destroy', nodes=[7, 4])), ['7', '4'])
        self.assertTrue(saved.load()['closed'])
        self.provider.assert_not_called()

    def test_copied_pointers_and_lease_paths_cannot_redirect_selective_destroy(self):
        self.bench(4, 10).lifecycle('create')
        selected, other = self.manager(4), self.manager(10)
        selected.load()
        other.load()
        cloud.save(selected.pointer, config.read(other.pointer))
        with self.assertRaisesRegex(ValueError, 'outside'):
            remote.manage(self.filename, 'destroy', nodes=[4])
        cloud.save(selected.pointer, {'directory': str(selected.root)})
        selected.record['leases'] = other.record['leases']
        selected.save()
        with self.assertRaisesRegex(ValueError, 'outside'):
            remote.manage(self.filename, 'destroy', nodes=[4])
        with self.assertRaisesRegex(ValueError, 'outside'):
            self.bench(4).install()
        self.provider.assert_not_called()

    def test_invalid_or_partial_selector_fails_before_any_action(self):
        for selector in ([], [4, 7], [4, 4], [4, 10.0], ['4'], 4, '4', [False]):
            with self.subTest(selector=selector), patch.object(instance.InstanceManager, 'action') as action:
                with self.assertRaises(ValueError):
                    remote.manage(self.filename, 'destroy', nodes=selector)
                action.assert_not_called()


if __name__ == '__main__':
    unittest.main()

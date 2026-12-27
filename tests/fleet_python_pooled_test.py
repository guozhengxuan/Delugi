"""Monitored interpreter gates using only temporary files and fake connections."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'benchmark'))
from bench import fleet_python, instance, remote
import wan_overlay


class PooledPython(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.nonce = 'a' * 32
        self.private = '/opt/delugi-python-' + self.nonce + '/bin/python3'
        self.hosts = [dict(replica=i, python_executable='/usr/bin/python3') for i in range(31)]
        self.copies = [dict(path=self.private, sha256='b'*64, stdlib_sha256='c'*64)
                       for _ in self.hosts]
        self.installs = {}
        self.connection = self.enterContext(patch.object(instance.prep, 'Connection'))
        self.connection.side_effect = lambda h: Mock(
            command=lambda args, **kwargs: self.command(h['replica'], args, **kwargs))

    def command(self, i, args, **kwargs):
        if fleet_python.INSTALL in args:
            self.installs.setdefault(i, []).append(tuple(args[-2:]))
            return SimpleNamespace(returncode=0, stderr=b'')
        if fleet_python.PROBE in args:
            data = self.copies[i].copy()
            if args[-2] == 'create':
                data['package'] = 'revision'
            else:
                self.assertEqual(args[0], self.private)
        else:
            request = json.loads(kwargs['input'])
            data = dict(public_key=str(i)) if request['action'] == 'key' else {}
        return SimpleNamespace(stdout=json.dumps(data))

    def test_uneven_fleet_installs_then_rechecks_all_before_wan(self):
        overlay = wan_overlay.settings(nodes=31)
        plans, leases = [], []
        offset = 0
        for region, size in enumerate([7, 6, 6, 6, 6]):
            plan = dict(region=str(region), vpc_id=f'vpc-{region}', maximum_instances=size,
                        monitored_budget=instance.cloud.N50_POLICY)
            plans.append(self.root / f'plan-{region}.json')
            instance.cloud.save(plans[-1], plan)
            rows = []
            for local in range(size):
                i = offset + local
                ip = f'8.8.8.{i+1}'
                self.hosts[i].update(instance_id=str(i), region=str(region), ssh='root@'+ip,
                                     advertised=wan_overlay.address(i, overlay)+':8000')
                rows.append(dict(InstanceId=str(i), Status='Running',
                                 PublicIpAddress=dict(IpAddress=[ip]),
                                 VpcAttributes=dict(VpcId=plan['vpc_id'],
                                     PrivateIpAddress=dict(IpAddress=[f'172.16.1.{local+1}']))))
            offset += size
            state = dict(plan=plan, instances=rows, inner_policy_drop=True, security_group='sg')
            path = self.root / f'lease-{region}.json'
            instance.cloud.save(path, state)
            leases.append(SimpleNamespace(plan=plan, path=path, state=state, _refresh=Mock(),
                                          call=Mock(), models=Mock()))
        bed = dict(lease_plans=plans, overlay=overlay, bandwidth_test={})
        settings = SimpleNamespace(root=self.root, data=dict(testbeds={'31': bed},
            timeouts=dict(install_s=60, minimum_remaining_s=600)))
        manager = instance.InstanceManager(settings, 31)
        manager.root = self.root
        manager.record = dict(overlay_nonce=self.nonce)
        manager._overlay(self.hosts, leases)
        self.assertEqual(self.installs, dict.fromkeys(range(31), [('align', 'update'), ('align', 'install')]))
        for i in range(31):
            receipt = instance.read(self.root/'package-install'/f'{i}.json')
            self.assertEqual(receipt['status'], 'completed')
            self.assertEqual([a['phase'] for a in receipt['attempts']], ['update', 'install'])
        self.assertEqual({h['python_executable'] for h in self.hosts}, {self.private})
        backend = SimpleNamespace(_require_live=lambda nodes: remote.Backend._require_live(backend, nodes), settings=settings, managers={31: manager}, remaining=lambda n: 1500,
            inventories={31: dict(hosts=self.hosts)}, authorization=dict(plan_sha256='x'))
        with patch.object(remote.wan_bandwidth, 'qualify', return_value=dict(passed=True)) as probe:
            remote.Backend.qualify_bandwidth(backend, 31, 1000)
            receipts = instance.read(self.root / 'python-before-wan.json')
            self.assertEqual(set(receipts), set(map(str, range(31))))
            self.assertEqual(receipts, instance.read(self.root / 'python-installed.json'))
            self.copies[30]['stdlib_sha256'] = 'd'*64
            with self.assertRaisesRegex(RuntimeError, 'mixed Python'):
                remote.Backend.qualify_bandwidth(backend, 31, 1000)
            probe.assert_called_once()
            self.assertTrue(backend.failed)

    def test_planned_membership_required_before_snapshot(self):
        for n, hosts in [(50, self.hosts), (31, self.hosts[:-1]),
                         (31, self.hosts[:-1] + [self.hosts[0]])]:
            with self.subTest(n=n, length=len(hosts)), self.assertRaisesRegex(ValueError, 'incomplete'):
                fleet_python.verify(hosts, self.root, self.nonce, nodes=n)
        self.connection.assert_not_called()
        with patch('common_sustained_remote.all_ok', return_value=dict(enumerate(self.copies[:-1]))):
            with self.assertRaisesRegex(ValueError, 'missing Python runtime receipts'):
                fleet_python.verify(self.hosts, self.root, self.nonce, nodes=31)
        self.assertEqual({h['python_executable'] for h in self.hosts}, {'/usr/bin/python3'})

    def test_only_pooled_policy_requires_runtime(self):
        plan = dict(monitored_budget=instance.cloud.N50_POLICY)
        self.assertFalse(fleet_python.requires_alignment(4, [plan] * 4))
        for n in [31, 50]:
            self.assertTrue(fleet_python.requires_alignment(n, [plan] * 5))
            self.assertFalse(fleet_python.requires_alignment(n, []))
            self.assertFalse(fleet_python.requires_alignment(n, [{}] * 5))
            with self.assertRaisesRegex(ValueError, 'inconsistent monitored'):
                fleet_python.requires_alignment(n, [{}] + [plan] * 4)


if __name__ == '__main__':
    unittest.main()

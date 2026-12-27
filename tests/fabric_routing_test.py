"""Exercise Fabric's managed overlay without ECS, SSH or WireGuard privileges."""
import base64
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'benchmark'))
from bench import fleet_python, instance, remote
import wan_overlay


class ManagedRouting(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.overlay = wan_overlay.settings(nodes=50)
        self.hosts, self.leases = [], []
        directory = self.root/'testbeds/50/fixture'
        for i in range(5):
            region = f'region-{i}'
            plan = dict(region=region, maximum_instances=10, vpc_id=f'vpc-{i}')
            rows = []
            for j in range(10):
                replica = 10*i+j
                public, private = f'8.8.8.{replica+1}', f'172.16.1.{j+1}'
                ident = f'i-{replica}'
                rows.append(dict(InstanceId=ident, Status='Running',
                    PublicIpAddress=dict(IpAddress=[public]), VpcAttributes=dict(
                        VpcId=plan['vpc_id'], PrivateIpAddress=dict(IpAddress=[private]))))
                self.hosts.append(dict(replica=replica, instance_id=ident, region=region,
                    ssh='root@'+public, python_executable='/usr/bin/python3',
                    advertised=wan_overlay.address(replica, self.overlay)+':8000'))
            state = dict(plan=plan, instances=rows[::-1], security_group=f'sg-{i}', inner_policy_drop=True)
            path = directory/f'lease-{i}.json'
            instance.cloud.save(path, state)
            instance.cloud.save(self.root/f'plan-{i}.json', plan)
            models = SimpleNamespace(AuthorizeSecurityGroupRequestPermissions=dict,
                                     AuthorizeSecurityGroupRequest=dict)
            self.leases.append(SimpleNamespace(plan=plan, state=state, path=path, models=models,
                call=Mock(), _refresh=Mock(), refresh=Mock(return_value=rows)))
        self.testbed = dict(lease_plans=[str(self.root/f'plan-{i}.json') for i in range(5)],
                            overlay=self.overlay, bandwidth_test={})
        self.settings = SimpleNamespace(root=self.root, data=dict(testbeds={'50': self.testbed},
            timeouts=dict(install_s=60, minimum_remaining_s=30)))
        self.manager = instance.InstanceManager(self.settings, 50)
        self.manager.root = directory
        self.manager.record = dict(overlay_nonce='a'*32)
        self.conn = self.enterContext(patch.object(instance.prep, 'Connection'))
        self.conn.return_value.command.side_effect = self.command

    @staticmethod
    def command(args, **kwargs):
        if 'input' not in kwargs:
            return SimpleNamespace(returncode=0, stderr=b'')
        req = json.loads(kwargs['input'])
        i = req['replica']
        if req['action'] == 'key':
            result = dict(public_key=base64.b64encode(bytes([i])*32).decode())
        else:
            result = dict(peers=wan_overlay.peers_for(i, req['peers'], req['settings']))
        return SimpleNamespace(stdout=json.dumps(result))

    def test_five_regions_private_peers_exact_firewall_and_public_ssh(self):
        before = deepcopy(self.hosts)
        self.manager._overlay(self.hosts, self.leases)
        report = instance.read(self.manager.root/'overlay.json')
        self.assertEqual(len(report), 50)
        for i, host in enumerate(self.hosts):
            self.assertEqual(host, dict(before[i], network_interface='dgw'+'a'*12))
            peers = report[str(i)]['peers']
            self.assertEqual(sum('private_ipv4' in p for p in peers), 9)
            self.assertEqual(sum('public_ipv4' in p for p in peers), 40)
            for peer in peers:
                j = peer['replica']
                if i//10 == j//10:
                    self.assertEqual(peer['private_ipv4'], f'172.16.1.{j%10+1}')
                else:
                    self.assertEqual(peer['public_ipv4'], f'8.8.8.{j+1}')
                self.assertEqual(peer['overlay_ipv4'], before[j]['advertised'].split(':')[0])
        for i, lease in enumerate(self.leases):
            verb, req = lease.call.call_args.args
            self.assertEqual(verb, 'authorize_security_group')
            self.assertEqual(req['security_group_id'], f'sg-{i}')
            sources = {f'172.16.1.{j+1}/32' for j in range(10)}
            sources.update(f'8.8.8.{j+1}/32' for j in range(50) if j//10 != i)
            self.assertEqual({p['source_cidr_ip'] for p in req['permissions']}, sources)
            self.assertTrue(all(p['ip_protocol']=='UDP' and p['port_range']=='51820/51820'
                                for p in req['permissions']))

    def test_no_fallback_for_invalid_private_placement(self):
        rows = [(l.plan, l.state['instances']) for l in self.leases]
        for key, val in [('VpcId', 'wrong'), ('PrivateIpAddress', None),
                         *[('PrivateIpAddress', dict(IpAddress=ips)) for ips in
                            ([], ['8.8.8.1'], ['10.231.0.1'], ['172.16.1.1'], ['10.1.1.1','10.1.1.2'])]]:
            with self.subTest(field=key, value=val), self.assertRaises(ValueError):
                altered = deepcopy(rows)
                altered[0][1][0]['VpcAttributes'][key] = val
                instance.overlay_members(self.hosts, altered, self.overlay)
        self.leases[0].state['instances'].pop()
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            self.manager._overlay(self.hosts, self.leases)
        self.conn.assert_not_called()

    def test_refuse_changed_private_binding_on_reuse_even_if_public_ips_match(self):
        m = self.manager
        m._overlay(self.hosts, self.leases)
        m.record.update(schema=1, identity=m.identity(), leases=[str(l.path) for l in self.leases],
                        expires_at='2099-01-01T00:00:00Z', status='ready')
        m.save()
        instance.cloud.save(m.pointer, dict(directory=str(m.root)))
        instance.cloud.save(m.root/'inventory.json', dict(hosts=self.hosts))
        with patch.object(instance.cloud, 'Lease', side_effect=self.leases*2):
            self.assertEqual(m.create()['hosts'], self.hosts)
            rows = self.leases[0].refresh.return_value
            rows[0]['VpcAttributes'], rows[1]['VpcAttributes'] = rows[1]['VpcAttributes'], rows[0]['VpcAttributes']
            with self.assertRaisesRegex(ValueError, 'placement changed'):
                m.create()
        self.assertIsNone(m.created_root)

    def test_refuse_drift_before_authorizing_firewall(self):
        lease = self.leases[0]
        def swap():
            rows = lease.state['instances']
            rows[0]['VpcAttributes'], rows[1]['VpcAttributes'] = rows[1]['VpcAttributes'], rows[0]['VpcAttributes']
        lease._refresh.side_effect = swap
        with self.assertRaisesRegex(ValueError, 'placement changed'):
            self.manager._overlay(self.hosts, self.leases)
        lease.call.assert_not_called()

    def test_managed_probe_uses_split_accounting_external_inventory_unchanged(self):
        guard = Mock()
        backend = SimpleNamespace(managers={50: SimpleNamespace(require_live=guard)},
            _require_live=lambda nodes: remote.Backend._require_live(backend, nodes),
            settings=self.settings, remaining=lambda n: 500,
            inventories={50: dict(hosts=self.hosts)}, authorization=dict(plan_sha256='x'))
        with patch.object(remote.wan_bandwidth, 'qualify', return_value=dict(passed=True)) as qualify:
            remote.Backend.qualify_bandwidth(backend, 50, 1000)
            self.assertTrue(qualify.call_args.kwargs['private_intra_region'])
            self.testbed['lease_plans'] = []
            remote.Backend.qualify_bandwidth(backend, 50, 1000)
            self.assertFalse(qualify.call_args.kwargs['private_intra_region'])
            self.assertEqual(guard.call_count, 2)

    def monitored_interpreters(self):
        for lease in self.leases:
            lease.plan['monitored_budget'] = instance.cloud.N50_POLICY
            instance.cloud.save(lease.path, lease.state)
        for path in self.testbed['lease_plans']:
            instance.cloud.save(path, dict(instance.read(path), monitored_budget=instance.cloud.N50_POLICY))
        prefix = '/opt/delugi-python-' + self.manager.record['overlay_nonce']
        self.private = prefix + '/bin/python3'
        self.copies = {i:dict(path=self.private, sha256='b'*64, stdlib_sha256='c'*64) for i in range(50)}
        self.interpreters = {i:[] for i in range(50)}
        def command(i, args, **kwargs):
            if fleet_python.PROBE in args:
                self.assertEqual(args[-1], prefix)
                self.interpreters[i].append(args[0])
                entry = self.copies[i].copy()
                if args[-2] == 'create':
                    entry['package'] = 'revision'
                return SimpleNamespace(stdout=json.dumps(entry))
            if fleet_python.INSTALL in args:
                self.assertEqual(args[-2], 'align')
            return self.command(args, **kwargs)
        self.conn.side_effect = lambda h: Mock(command=lambda *a, **kw: command(h['replica'], *a, **kw))

    def test_monitored_setup_rejects_mixed_interpreters_before_opening_overlay(self):
        self.monitored_interpreters()
        self.copies[16]['sha256'] = 'a'*64
        self.copies[47]['stdlib_sha256'] = 'd'*64
        original = deepcopy(self.hosts)
        with self.assertRaisesRegex(RuntimeError, 'mixed Python'):
            self.manager._overlay(self.hosts, self.leases)
        self.assertEqual(original, self.hosts)
        receipts = instance.read(self.manager.root/'python-installed.json')
        self.assertEqual(len(receipts), 50)
        self.assertNotEqual(receipts['16']['sha256'], receipts['0']['sha256'])
        for lease in self.leases:
            lease.call.assert_not_called()

    def test_monitored_wan_rechecks_python_against_installation(self):
        self.monitored_interpreters()
        backend = SimpleNamespace(
            _require_live=lambda nodes: remote.Backend._require_live(backend, nodes),
            settings=self.settings, remaining=lambda n: 500, managers={50:self.manager},
            inventories={50: dict(hosts=self.hosts)}, authorization=dict(plan_sha256='x'))
        self.manager._overlay(self.hosts, self.leases)
        self.assertEqual({h['python_executable'] for h in self.hosts}, {self.private})
        with patch.object(remote.wan_bandwidth, 'qualify', return_value=dict(passed=True)) as qualify:
            remote.Backend.qualify_bandwidth(backend, 50, 1000)
            qualify.assert_called_once()
            for commands in self.interpreters.values():
                self.assertEqual(commands, ['/usr/bin/python3', self.private, self.private])
            for key in ('sha256', 'stdlib_sha256'):
                original = deepcopy(self.copies)
                for receipt in self.copies.values():
                    receipt[key] = 'f'*64
                with self.assertRaisesRegex(RuntimeError, 'changed before WAN'):
                    remote.Backend.qualify_bandwidth(backend, 50, 1000)
                self.copies = original
            self.hosts[47]['python_executable'] = '/usr/bin/python3'
            with self.assertRaisesRegex(RuntimeError, 'private Python missing'):
                remote.Backend.qualify_bandwidth(backend, 50, 1000)
            qualify.assert_called_once()
            self.assertTrue(backend.failed)

    def test_only_monitored_setup_requests_versioned_python(self):
        version = 'python%d.%d' % sys.version_info[:2]
        for policy in ('network', 'align'):
            with patch.object(sys, 'argv', ['-c', policy, 'install']), \
                    patch('subprocess.call', return_value=0) as run, self.assertRaises(SystemExit) as status:
                exec(fleet_python.INSTALL, {})
            self.assertEqual(status.exception.code, 0)
            run.assert_called_once()
            packages = run.call_args.args[0]
            for p in (version, version+'-minimal', 'lib'+version+'-stdlib', 'lib'+version+'-minimal'):
                self.assertEqual(p in packages, policy == 'align')
            self.assertIn('wireguard-tools', packages)


if __name__ == '__main__':
    unittest.main()

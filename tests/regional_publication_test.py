"""Offline release transfer tests. No cloud, SSH or Internet sockets."""
from contextlib import contextmanager
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'benchmark'))
from bench import remote
import aliyun_bench
import publication_relay as relay
import regional_publication as publication
import wan_overlay


class RegionalDistribution(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.archive = self.root / 'artifact.tar.gz'
        self.archive.write_bytes(b'prebuilt release')
        self.digest = sha256(self.archive.read_bytes()).hexdigest()
        self.overlay = wan_overlay.settings(nodes=31)
        self.nonce = 'e' * 32
        self.interface = wan_overlay.identity(self.nonce)[0]
        self.hosts = [dict(replica=i, region=f'region-{i % 5}', ssh=f'root@host-{i}',
                           advertised=wan_overlay.address(i, self.overlay) + ':8000',
                           network_interface=self.interface, control_port=8001,
                           identity_file=str(self.archive), known_hosts_file=str(self.archive),
                           budget=dict(cpus=[0], enforcement='dedicated_host', memory_bytes=2**30))
                      for i in range(31)]
        self.inventory = dict(schema=1, hosts=self.hosts)
        self.guards = 0

    def guard(self):
        self.guards += 1

    def run_publication(self, protocols, publish):
        return publication.publish_all(self.inventory, self.overlay, self.nonce, protocols,
                                       publish, self.guard)

    def test_five_senders_twenty_six_private_receivers_and_31_receipts(self):
        uploads, downloads, servers, checks = [], {}, {}, []
        @contextmanager
        def serve(connection, params):
            region = connection.host['region']
            self.assertEqual(params['interface'], self.interface)
            self.assertEqual(params['sha256'], self.digest)
            self.assertEqual(set(params['peers']), {h['advertised'].split(':')[0] for h in self.hosts
                                                   if h['region'] == region and h != connection.host})
            servers[region] = params
            yield 18001 + connection.host['replica']

        def command(connection, args, **kwargs):
            if 'stdin' in kwargs:
                uploads.append(connection.host['replica'])
                self.assertEqual(kwargs['stdin'].read(), self.archive.read_bytes())
            elif args[1:4] == ['-I', '-B', '-c'] and 'SO_BINDTODEVICE' in args[4]:
                request = json.loads(args[-1])
                self.assertEqual(request['seed'], servers[connection.host['region']]['local'])
                self.assertEqual(request['sha256'], self.digest)
                downloads[connection.host['replica']] = request['port']
            elif 'verify' in args:
                checks.append(connection.host['replica'])
                return SimpleNamespace(stdout=json.dumps({'binary_sha256': 'b'*64}))

        def publish(protocol, transfer):
            self.assertEqual(transfer.workers, 16)
            return aliyun_bench.publish(self.inventory, self.archive, self.digest, 'b'*64, self.root/'pub',
                                         compact=True, transfer=transfer)
        with patch.object(publication, '_serving', serve), patch.object(publication, '_port', lambda x:x), \
                patch.object(aliyun_bench.Connection, 'command', command):
            results = self.run_publication(['raptr', 'delugi'], publish)
        self.assertIs(results['raptr'], results['delugi'])
        self.assertEqual(sorted(uploads), list(range(5)))
        self.assertEqual(sorted(checks), list(range(31)))
        self.assertEqual(downloads, {i:18001+i%5 for i in range(5,31)})
        self.assertGreaterEqual(self.guards, 31)

    def test_native_relay_still_requires_every_receipt(self):
        import unified_publication as native
        import unified_publication_test as fixtures
        fixture = fixtures.UnifiedPublication()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        profile = 'commit-moonshot'
        packed = fixture.package(profile)
        seen = []

        class Connection:
            def __init__(self, host):
                self.id = host['replica']

            def prepare(self, nonce, digest):
                self.nonce = nonce
                if digest != packed['sha256']:
                    raise AssertionError('missing release hash')

            def upload(self, path, destination):
                if Path(destination).name == 'bundle.tar.gz':
                    seen.append(self.id)

            def python(self):
                return 'python3'

            def command(self, args, **kwargs):
                if args[-1] == '_install':
                    request = json.loads(kwargs['input'])
                    receipt = native._receipt(request, native._root(request['nonce']))
                    if self.id == 30:
                        receipt['archive_sha256'] = '0' * 64
                    return SimpleNamespace(stdout=json.dumps(receipt))

        for host in self.hosts:
            host['python_executable'] = '/usr/bin/python3'
        transfer = publication.Transfer(publication._groups(self.hosts, self.overlay, self.interface),
                                        self.interface, Connection, 16, self.guard)
        with patch.object(publication, '_serving'), patch.object(publication, '_port', return_value=18001):
            with self.assertRaisesRegex(ValueError, 'different unified artifact'):
                native.publish(self.inventory, packed['archive'], profile, self.root/'native',
                               expected_sha256=packed['sha256'], transfer=transfer)
        self.assertEqual(sorted(seen), list(range(5)))
        self.assertFalse((self.root/'native'/'deployment.json').exists())

    def test_controller_accepts_only_explicit_ephemeral_port(self):
        for wire in (b'22\n', b'65536\n', b'25555', b'55555\n'):
            read, write = os.pipe()
            with os.fdopen(write, 'wb') as out:
                out.write(wire)
            with os.fdopen(read, 'rb') as stream:
                child = SimpleNamespace(stdout=stream)
                if wire == b'55555\n':
                    self.assertEqual(publication._port(child), 55555)
                else:
                    with self.assertRaisesRegex(ValueError, 'listener'):
                        publication._port(child)

    def test_two_releases_overlap_and_share_pinned_per_host_master(self):
        barrier = threading.Barrier(2)
        paths = []
        def publish(protocol, transfer):
            self.assertEqual(transfer.workers, 8)
            connection = transfer.connect(self.hosts[0])
            self.assertIn('ForwardAgent=no', connection.argv(['true']))
            paths.append(connection.control_path)
            barrier.wait(timeout=3)
            return protocol
        self.assertEqual(len(self.run_publication(['raptr', 'autobahn'], publish)), 2)
        self.assertEqual(*paths)
        self.assertFalse(paths[0].parent.exists())

    def test_capture_rechecks_private_python_during_publication_and_joins_before_dispatch(self):
        plan = self.root/'lease.json'
        plan.write_text(json.dumps({'monitored_budget': remote.cloud.N50_POLICY}))
        bed = dict(lease_plans=[plan]*5, overlay=self.overlay)
        manager = SimpleNamespace(root=self.root, record={'overlay_nonce': self.nonce})
        backend = SimpleNamespace(inventories={31:self.inventory}, managers={31:manager}, failed=False,
                                  settings=SimpleNamespace(data={'testbeds':{'31':bed}}),
                                  authorization={'offline_verifiers':{'raptr': {}}}, _require_live=Mock())
        for fail in (False, True):
            barrier = threading.Barrier(2)
            def check(*args, **kwargs):
                barrier.wait(timeout=3)
                if fail:
                    raise RuntimeError('mixed Python')
            def deploy(*args):
                barrier.wait(timeout=3)
                return {'raptr':'ok'}
            with patch.object(remote.fleet_python, 'verify', side_effect=check) as verify, \
                    patch.object(publication, 'publish_all', side_effect=deploy), \
                    patch.object(remote.wan_bandwidth, 'qualify', side_effect=AssertionError('active probe')):
                if fail:
                    with self.assertRaisesRegex(RuntimeError, 'mixed Python'):
                        remote.Backend.publish_all(backend, 31, ['raptr'])
                else:
                    records = remote.Backend.publish_all(backend, 31, ['raptr'])
                    self.assertEqual(records['raptr'], 'ok')
                self.assertIs(backend.failed, fail)
                verify.assert_called_once_with(self.hosts, self.root, self.nonce, nodes=31, recheck=True)

    def test_owned_session_cleanup_fans_out_and_reports_failure(self):
        barrier = threading.Barrier(3)
        def close(argv, **kw):
            barrier.wait(timeout=3)
            path = Path(argv[argv.index('-S')+1])
            if argv[-1] == 'root@host-0':
                return SimpleNamespace(returncode=255)
            path.unlink()
            return SimpleNamespace(returncode=0)
        with patch.object(aliyun_bench.subprocess, 'run', side_effect=close), \
                self.assertRaisesRegex(RuntimeError, r'replicas \[0\]'):
            with aliyun_bench.campaign_connections() as connect:
                for host in self.hosts[:3]:
                    connect(host).control_path.touch()

    def test_stop_and_bad_overlay_block_upload(self):
        def publish(protocol, transfer):
            transfer.distribute(self.archive, '/tmp/fixture', self.digest)
        def stopped():
            raise TimeoutError('monitor stop')
        with patch.object(aliyun_bench.Connection, 'command', side_effect=AssertionError('no SSH')):
            with self.assertRaisesRegex(TimeoutError, 'monitor stop'):
                publication.publish_all(self.inventory, self.overlay, self.nonce, ['raptr'], publish, stopped)
            self.hosts[1]['network_interface'] = 'eth0'
            with self.assertRaisesRegex(ValueError, 'managed overlay'):
                self.run_publication(['raptr'], publish)

    def test_receiver_failure_closes_all_senders_and_blocks_publication(self):
        closed = []
        @contextmanager
        def serve(connection, params):
            try:
                yield 18001
            finally:
                closed.append(connection.host['replica'])
        def command(connection, args, **kwargs):
            if 'stdin' not in kwargs:
                raise RuntimeError('receiver unavailable')
        def publish(protocol, transfer):
            return aliyun_bench.publish(self.inventory, self.archive, self.digest, 'b'*64, self.root/'pub',
                                         compact=True, transfer=transfer)
        with patch.object(publication, '_serving', serve), patch.object(publication, '_port', lambda x:x), \
                patch.object(aliyun_bench.Connection, 'command', command):
            with self.assertRaisesRegex(RuntimeError, 'receiver unavailable'):
                self.run_publication(['raptr'], publish)
        self.assertEqual(sorted(closed), list(range(5)))
        self.assertFalse((self.root/'pub'/'inventory.json').exists())

    def test_relay_rejects_truncation_trailing_and_mutation_before_install(self):
        target = self.root / 'incoming'
        raw = self.archive.read_bytes()
        def send(data):
            left, right = socket.socketpair()
            with left, right:
                left.sendall(data)
                left.shutdown(socket.SHUT_WR)
                relay.store(right, target, len(raw), self.digest)
        for data in (raw[:-1], raw+b'?', b'?' + raw[1:]):
            with self.assertRaises(ValueError):
                send(data)
            self.assertFalse(target.exists())
        target.symlink_to(self.archive)
        with self.assertRaises(ValueError):
            send(raw)
        target.unlink()
        send(raw)
        send(raw)
        self.assertEqual(target.read_bytes(), raw)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(set(self.root.iterdir()), {target,self.archive})

    def test_sender_only_serves_allowlisted_peer_once_and_stops_on_cancellation(self):
        listener = Mock()
        listener.getsockname.return_value = ('10.0.0.1', 18001)
        unknown = Mock()
        sender, recipient = socket.socketpair()
        listener.accept.side_effect = [(unknown, ('10.0.0.9', 1234)), (sender, ('10.0.0.2', 2567))]
        data = self.archive.read_bytes()
        with sender, recipient, patch.object(relay.sys, 'stdout', io.StringIO()), \
                patch.object(relay.select, 'select', return_value=([listener], [], [])):
            relay.serve(listener, ['10.0.0.2'], self.archive, len(data), self.digest)
            unknown.close.assert_called_once()
            self.assertEqual(recipient.recv(1024), data)
        with patch.object(relay.sys, 'stdout', io.StringIO()), \
                patch.object(relay.select, 'select', return_value=([sys.stdin], [], [])):
            with self.assertRaisesRegex(RuntimeError, 'cancelled'):
                relay.serve(listener, ['10.0.0.2'], self.archive, len(data), self.digest)


if __name__ == '__main__':
    unittest.main()

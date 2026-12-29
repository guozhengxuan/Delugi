"""Local-only checks for bounded, role-scoped WAN calibration."""
import io
import json
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import native_network
import remote_deployment


class Echo:
    """A fake SSH subprocess. The real start and stop code still handles it."""
    def __init__(self, command):
        self.command = command
        self.stdout = io.StringIO('{"ready":true}\n')
        self.stdout.echo = self
        self.stderr = io.StringIO()
        self.stdin = io.StringIO()
        close = self.stdin.close

        def finish_request():
            self.request = json.loads(self.stdin.getvalue())
            close()

        self.stdin.close = finish_request
        self.closed = False

    def poll(self):
        return 0 if self.closed else None

    def wait(self, timeout):
        self.closed = True

    def terminate(self):
        self.closed = True


class NativeWanEchoTest(unittest.TestCase):
    def test_aliyun_capture_does_not_spawn_bandwidth_or_delay_probes(self):
        network = self.network(31)
        network.skip_observation = True
        report = network.configure_network()
        self.assertFalse(report['bandwidth_calibrated'])
        self.assertFalse(report['synthetic_network_changes'])
        self.assertIsNone(report['observed_rtt'])
        self.assertEqual(network.clear_network(), {'synthetic_network_changes': False})
        self.assertEqual(self.probes, [])
        self.check_cleanup(network, 0)

    def network(self, size=4, roles=3):
        hosts = [dict(replica=i, ssh=f'user@host-{i}', network_interface='eth0',
                      identity_file=__file__, known_hosts_file=__file__, python_executable='/usr/bin/python3',
                      binary={'path': '/tmp/node', 'sha256': '1' * 64},
                      budget={'enforcement': 'dedicated_host', 'cpus': [0], 'memory_bytes': 1024})
                 for i in range(size)]
        endpoints = [dict(replica=i, peer=[dict(ip=f'10.0.0.{i+1}', port=9000+6*i+p)
                                           for p in (0, 1, 5)[:roles]]) for i in range(size)]
        network = native_network.NativeNetwork(dict(hosts=hosts, endpoints=endpoints, nonce='a'*32,
            network={'mode':'observed-wan-v1', 'delay_ms':0, 'rate_mbps':100}), Path('/tmp/trial'), {})
        self.echoes, self.signals, self.probes = [], [], []
        self.start_barrier = self.stop_barrier = None
        self.fail_start = self.fail_probe = None
        self.fail_stop = set()

        def popen(command, **kwargs):
            echo = Echo(command)
            self.echoes.append(echo)
            return echo

        def select(read, write, errors, timeout):
            self.assertEqual(timeout, 20)
            if self.start_barrier:
                self.start_barrier.wait()
            return ([] if read[0].echo.request['port'] == self.fail_start else read), [], []

        def rpc(host, req):
            if req['action'] == 'signal':
                self.signals.append((host['ssh'], req))
                if self.stop_barrier:
                    self.stop_barrier.wait()
                if host['replica'] in self.fail_stop:
                    raise RuntimeError('test signal failure')
                return {}
            self.assertEqual(req['action'], 'probe')
            self.assertEqual(req['count'], 20)
            self.assertEqual(sum(not echo.closed for echo in self.echoes), size)
            self.probes.append((host['replica'], req['ip'], req['port']))
            if req['port'] == self.fail_probe:
                raise RuntimeError('test probe failure')
            value = req['port'] / 100
            return dict(median_rtt_ms=value, samples_ms=[value]*20)

        network.rpc = rpc
        for module, name, stub in ((remote_deployment.subprocess, 'Popen', popen),
                                   (remote_deployment.select, 'select', select)):
            patched = patch.object(module, name, stub)
            patched.start()
            self.addCleanup(patched.stop)
        return network

    def check_cleanup(self, network, count):
        self.assertEqual(len(self.echoes), count)
        self.assertEqual(len(self.signals), count)
        self.assertEqual(len({e.request['state'] for e in self.echoes}), count)
        for echo in self.echoes:
            self.assertTrue(echo.closed and echo.stdin.closed and echo.stdout.closed and echo.stderr.closed)
            self.assertIn('StrictHostKeyChecking=yes', echo.command)
            self.assertEqual(echo.request['lifetime_seconds'], 180)
            self.assertEqual(echo.request['nonce'], network.nonce)
            self.assertTrue(echo.request['state'].startswith(network.remote_directory + '/echo-observed-wan-role'))
            self.assertIn((echo.command[-2], dict(action='signal', signal='SIGTERM', nonce=network.nonce,
                                                  state=echo.request['state'])), self.signals)
        for i, host in network.hosts.items():
            self.assertEqual(host['advertised'], f'10.0.0.{i+1}:{9000+6*i}')

    def test_fifty_hosts_three_complete_role_rings_with_exact_ports(self):
        network = self.network(50)
        report = network.configure_network()
        rows = report['observed_rtt']
        self.assertEqual(len(rows), 150)
        self.assertFalse(report['synthetic_network_changes'])
        self.assertEqual(len(network.calibration_records(rows[::-1])), 150)
        expected = {(i, f'10.0.0.{(i+1)%50+1}', 9000+6*((i+1)%50)+offset)
                    for i in range(50) for offset in (0, 1, 5)}
        self.assertEqual(set(self.probes), expected)
        self.assertEqual({e.request['port'] for e in self.echoes}, {p for _, _, p in expected})
        for row in rows:
            port = 9000 + 6 * row['destination'] + (0, 1, 5)[row['protocol_role_index']]
            self.assertEqual(row['samples_ms'], [port/100]*20)
        self.check_cleanup(network, 150)

    def test_bounded_start_and_stop_each_run_concurrently(self):
        network = self.network(4, roles=1)
        self.start_barrier = threading.Barrier(2, timeout=3)
        self.stop_barrier = threading.Barrier(2, timeout=3)
        with patch.object(native_network, 'WAN_ECHO_WORKERS', 2):
            self.assertEqual(len(network.configure_network()['observed_rtt']), 4)
        self.check_cleanup(network, 4)

    def test_failed_readiness_in_later_role_cleans_every_started_host(self):
        network = self.network()
        self.fail_start = 9001
        with self.assertRaisesRegex(RuntimeError, 'did not become ready'):
            network.configure_network()
        self.check_cleanup(network, 8)
        self.assertEqual(len(self.probes), 4)
        self.assertNotIn('observed_rtt', network.network_evidence)

    def test_probe_failure_stops_all_echoes_before_returning(self):
        network = self.network()
        self.fail_probe = 9001
        with self.assertRaisesRegex(RuntimeError, 'test probe failure'):
            network.configure_network()
        self.check_cleanup(network, 8)

    def test_signal_failures_do_not_skip_other_hosts_or_publish_results(self):
        network = self.network()
        self.fail_stop = {0, 2}
        with self.assertRaisesRegex(RuntimeError, 'host-0.*host-2'):
            network.configure_network()
        self.check_cleanup(network, 4)
        self.assertEqual(len(network.network_evidence['echo_cleanup_errors']), 2)
        self.assertNotIn('observed_rtt', network.network_evidence)

    def test_exact_peer_roles_and_raw_rtt_are_required(self):
        network = self.network(50)
        rows = [dict(source=i, destination=(i+1)%50, protocol_role_index=k,
                     samples_ms=[32]*20, median_rtt_ms=32) for k in range(3) for i in range(50)]
        for replacement in ([], [rows[0]], [dict(rows[-1], destination=1)],
                            [dict(rows[-1], protocol_role_index=3)], [dict(rows[-1], protocol_role_index=False)],
                            [dict(rows[-1], median_rtt_ms=30)], [dict(rows[-1], samples_ms=[32]*19)],
                            [{k:v for k,v in rows[-1].items() if k!='protocol_role_index'}]):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                network.calibration_records(rows[:-1]+replacement)
        network.endpoints[1]['peer'].pop()
        with self.assertRaisesRegex(ValueError, 'role population'):
            network.configure_network()
        self.assertEqual(self.echoes, [])


if __name__ == '__main__':
    unittest.main()

"""No SSH, sysctl writes or external testbeds. Linux smoke runs read-only."""
import copy
import csv
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'benchmark')]
import compact_campaign
import campaign_adapters
import campaign_execute
import sweep_results
from bench.config import parameters
import tcp_window as tcp
import tcp_window_guard as guard
import tcp_window_sampler as sampler

ON = dict(retain_after_idle=True, sample_ms=100)
INHERIT = dict(retain_after_idle=None, sample_ms=20)


class Plan(unittest.TestCase):
    def setUp(self):
        self.params = json.loads((ROOT/'benchmark/configs/sweep.parameters.json').read_bytes())

    def test_one_policy_for_every_profile_and_independent_plan_binding(self):
        legacy = parameters(self.params)
        self.assertNotIn('tcp_window', legacy)
        self.params['node']['tcp_window'] = ON
        config = parameters(self.params)
        self.assertNotEqual(compact_campaign.digest(legacy), compact_campaign.digest(config))
        self.assertEqual(set(config['protocols']), set(compact_campaign.ALL_PROTOCOLS))
        for profile in config['protocols']:
            original = campaign_adapters.resolve(legacy, profile, 4, 100)
            row = campaign_adapters.resolve(config, profile, 4, 100)
            self.assertEqual(row['effective'].pop('tcp_window'), ON)
            self.assertEqual(row['effective'], original['effective'])
            self.assertEqual(row['allocation'], original['allocation'])

    def test_policy_validation(self):
        for value in (None, {}, dict(ON, retain_after_idle=0), dict(ON, retain_after_idle='off'),
                      dict(ON, mtu=1380), *(dict(ON, sample_ms=n) for n in [1, -1, 5001, True, 50.5])):
            with self.assertRaises(ValueError):
                parameters(dict(self.params, node=dict(self.params['node'], tcp_window=value)))
        for retain in (None, True, False):
            for ms in (0, 20, 5000):
                self.assertEqual(tcp.settings(dict(retain_after_idle=retain, sample_ms=ms))['sample_ms'], ms)

    def test_addresses_and_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp)/'fake'
            key.touch()
            hosts = [dict(replica=i, advertised=f'192.0.2.{i+1}:8000', ssh=f'bench@r{i}',
                          control_port=8001, known_hosts_file=str(key), identity_file=str(key),
                          budget=dict(cpus=[0],memory_bytes=4096,enforcement='dedicated_host'))
                     for i in range(4)]
            hosts[0]['budget'].update(enforcement='cgroup', cgroup_parent='/test')
            commands = list(tcp.commands(hosts[::-1], ON, 'pass'))
            self.assertFalse(commands[0][1]['writable'])
            self.assertTrue(commands[1][1]['writable'])
            self.assertEqual(commands[1][1]['peer_ips'], ['192.0.2.1','192.0.2.3','192.0.2.4'])
            self.assertTrue(all('StrictHostKeyChecking=yes' in args for args, req in commands))
            with self.assertRaises(ValueError):
                list(tcp.commands(hosts+[hosts[0]], ON, 'pass'))


class Rollback(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name)/'fake-control'
        self.path.write_text('1\n')
        self.lock = Path(self.folder.name)/'net'
        self.lock.touch()
        self.files = patch.object(guard, 'SYSCTL', self.path)
        self.files.start()
        self.addCleanup(self.files.stop)
        original = os.open
        def fd(path, *args):
            return original(self.lock if path == '/proc/self/ns/net' else path, *args)
        opener = patch.object(guard.os, 'open', fd)
        opener.start()
        self.addCleanup(opener.stop)
        write = patch.object(guard, 'set_policy', lambda value: self.path.write_text(str(value)))
        write.start()
        self.addCleanup(write.stop)

    def test_restore_on_exception_and_no_overlapping_owner(self):
        with self.assertRaisesRegex(RuntimeError, 'simulated failure'):
            with guard.Policy(True, True):
                self.assertEqual(guard.read_policy(), 0)
                with self.assertRaises(BlockingIOError):
                    with guard.Policy(False, True):
                        self.fail('concurrent guard succeeded')
                raise RuntimeError('simulated failure')
        self.assertEqual(guard.read_policy(), 1)

    def test_read_only_policy_and_midrun_drift(self):
        with self.assertRaises(RuntimeError):
            with guard.Policy(True, False):
                self.fail()
        with guard.Policy(None, False) as policy:
            self.assertFalse(policy.changed)
        with self.assertRaisesRegex(RuntimeError,'readback'):
            with guard.Policy(True, True) as p:
                self.path.write_text('1')
                p.verify()
        self.assertEqual(guard.read_policy(), 1)

    def test_apply_then_error_rolls_back(self):
        def write(value):
            self.path.write_text(str(value))
            if value == 0:
                raise OSError('failed after write')
        with patch.object(guard, 'set_policy', write), self.assertRaises(OSError):
            with guard.Policy(True, True):
                self.fail()
        self.assertEqual(guard.read_policy(), 1)

    def test_unavailable_readback_still_restores(self):
        with patch.object(guard, 'read_policy', side_effect=[1, OSError(), OSError()]):
            with self.assertRaises(OSError), guard.Policy(True, True):
                self.fail()
        self.assertEqual(guard.read_policy(), 1)

    def test_embedded_guard_restores_on_end_disconnect_and_terminate(self):
        # A real child process runs the transmitted source against two regular
        # files. No /proc write or sudo path is available in this test.
        code = tcp.source().replace('/proc/sys/net/ipv4/tcp_slow_start_after_idle', str(self.path))
        code = code.replace('/proc/self/ns/net', str(self.lock))
        code = code.replace('os.geteuid() == 0', 'True')
        self.assertNotIn('/proc/', code)
        req = dict(policy=dict(ON, sample_ms=0), writable=True)
        for action in ('normal', 'eof', 'term'):
            with self.subTest(action=action), subprocess.Popen(
                    [sys.executable, '-I', '-u', '-c', code], stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, bufsize=0) as proc:
                proc.stdin.write(json.dumps(req).encode() + b'\n')
                self.assertEqual(tcp.receive(proc, 5, 1024)['effective'], 0)
                self.assertEqual(guard.read_policy(), 0)
                if action == 'normal':
                    proc.stdin.write(b'X')
                    self.assertEqual(tcp.receive(proc, 5, 1024)['restored'], 1)
                elif action == 'eof':
                    proc.stdin.close()
                else:
                    proc.terminate()
                self.assertEqual(proc.wait(timeout=5) == 0, action == 'normal')
                self.assertEqual(guard.read_policy(), 1)


def report():
    mock = sampler.Sampler(['127.0.0.1'],['127.0.0.1'])
    with patch.object(sampler, '_dump', return_value=[]):
        mock.sample()
    return dict(policy=INHERIT, observer_sha256='c'*64, scope='loopback', schema=tcp.SCHEMA,
                trace_columns=['monotonic_us',*guard.COLUMNS], trace_limit=guard.TRACE_LIMIT,
                hosts=[dict(original=1,effective=1,restored=1,start_us=10,end_us=1010,
                            trace=[],summary=mock.summary())])


class Integration(unittest.TestCase):
    def test_measured_trace_replay_and_trial_export(self):
        r = report()
        h = r['hosts'][0]
        h['trace'] = [[15, 2, 1, 10, 20, 30, 1000, 90000, 1, 1, 20]]
        summary = h['summary']
        for row in (summary, summary['per_peer']['0']):
            row.update(nonempty_samples=1, connection_samples=2, cwnd_segments_sum=30,
                       cwnd_segments_min=10, cwnd_segments_max=20, tx_queue_bytes_peak=1000,
                       rtt_us_sum=90000, retrans_out_segments_peak=1,
                       queued_connection_samples=1, queued_cwnd_segments_sum=20)
        tcp.check(r, INHERIT, 4, True)
        trial = dict(trial_id='example', protocol='commit-moonshot', nodes=4, case='healthy',
                     phase='coarse', rate=100, status='completed', repeat=0, duration_s=1)
        raw = dict(cohort=dict(scheduled=100, admitted=100, completed=100,
                              window=dict(completion_count=100, unique_completion_tps=100)))
        original = sweep_results.metrics(raw, trial)
        measured = sweep_results.metrics(dict(raw, tcp_window=r), trial)
        self.assertEqual({k:v for k,v in measured.items() if not k.startswith('tcp_')}, original)
        with tempfile.TemporaryDirectory() as tmp:
            sweep_results.export_reports({'rows': [dict(trial, metrics=measured)]}, tmp)
            with (Path(tmp)/'summary.csv').open() as stream:
                line = next(csv.DictReader(stream))
            self.assertEqual(float(line['tcp_cwnd_mean_segments']), 15)
            self.assertEqual(float(line['tcp_queued_cwnd_mean_segments']), 20)
            self.assertEqual(float(line['tcp_srtt_mean_ms']), 45)
        h['trace'][0][7] += 1
        with self.assertRaisesRegex(ValueError, 'socket totals'):
            tcp.check(r, INHERIT, 4, True)

    def test_frozen_evidence_and_no_fabricated_zero(self):
        r = report()
        tcp.check(r, INHERIT, 4, True)
        self.assertIsNone(tcp.metrics(r)['tcp_cwnd_mean_segments'])
        self.assertEqual(tcp.metrics(r)['tcp_sampled_hosts'], 0)
        for bad in (None, dict(r, scope='other'), dict(r, hosts=[]),dict(r, policy=ON)):
            with self.assertRaises(ValueError):
                tcp.check(bad, INHERIT, 4, True)
        for field in ('effective','restored'):
            changed=copy.deepcopy(r)
            changed['hosts'][0][field]=0
            with self.assertRaises(ValueError):
                tcp.check(changed, INHERIT, 4, True)
        with self.assertRaises(ValueError):
            tcp.check(r, None, 4, True)
        tcp.check(None, None, 4, True)

    def test_remote_common_and_native_paths_save_evidence_after_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            for p in compact_campaign.ALL_PROTOCOLS:
                value = dict(protocol=p, nodes=4, effective=dict(tcp_window=ON), requested=dict(tcp_window=ON))
                raw = {'hosts': list(range(4))}
                publication = raw if p in ('delugi', 'raptr') else dict(inventory=raw)
                def observe(policy, hosts, callback):
                    self.assertEqual(policy, ON)
                    self.assertEqual(hosts, raw['hosts'])
                    return callback(), {'observed':p}
                with patch.object(tcp, 'observe', observe), patch.object(campaign_execute,
                        '_run_published', return_value={'status':'completed'}) as execute:
                    result=campaign_execute.run_published(value,publication,tmp,{})
                    execute.assert_called_once()
                    self.assertEqual(result['tcp_window']['observed'],p)
                    self.assertEqual(result,json.loads((Path(tmp)/'result.json').read_text()))

    def test_reject_policy_drift_before_remote_setup(self):
        for requested, effective in (({}, {'tcp_window': ON}), ({'tcp_window': ON}, {})):
            with patch.object(tcp, 'observe') as observer, self.assertRaisesRegex(ValueError, 'differs'):
                campaign_execute.run_published(dict(requested=requested, effective=effective), {}, None, {})
            observer.assert_not_called()

    def test_all_peers_released_on_partial_guard_failure(self):
        closed=[]
        class Session:
            def __init__(self, i):self.i=i
            def start(self):
                if self.i==1:raise RuntimeError('cannot apply')
            def close(self):closed.append(self.i)
        with patch.object(tcp,'commands',return_value=[(i,) for i in range(4)]), patch.object(tcp,'Session',Session):
            with self.assertRaisesRegex(RuntimeError,'cannot apply'):
                tcp.observe(ON, list(range(4)),lambda:self.fail('trial ran before all readbacks'))
        self.assertEqual(sorted(closed),list(range(4)))

    @unittest.skipUnless(sys.platform=='linux', 'Linux TCP_INFO and sysctl')
    def test_real_guard_read_only(self):
        def exchange():
            with socket.socket() as listener:
                listener.bind(('127.0.0.1',0))
                listener.listen()
                with socket.create_connection(listener.getsockname()) as out, listener.accept()[0] as inc:
                    out.sendall(b'test')
                    self.assertEqual(inc.recv(4),b'test')
                    time.sleep(.15)
            return 'ok'
        result,r=tcp.observe(INHERIT,None,exchange)
        self.assertEqual(result,'ok')
        self.assertGreater(tcp.metrics(r)['tcp_socket_samples'],0)
        self.assertGreater(tcp.metrics(r)['tcp_cwnd_mean_segments'],0)
        with self.assertRaisesRegex(RuntimeError, 'preconfigure'):
            tcp.observe(dict(ON, retain_after_idle=bool(guard.read_policy())),None,exchange)
        _,r=tcp.observe(dict(INHERIT,sample_ms=0),None,lambda:None)
        self.assertEqual(tcp.metrics(r)['tcp_sample_ms'],0)

"""Offline checks for the exact per-replica Aliyun bootstrap path."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'benchmark'))
from bench import aliyun_packages as packages, fleet_python
from common_sustained_remote import all_ok


INDEX = (b'E: Could not get lock /var/lib/apt/lists/lock. It is held by process 20 (perl)\n'
         b'E: Unable to lock directory /var/lib/apt/lists/\n')
FRONT = (b'E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), '
         b'is another process using it?\n')


def response(err=b'', code=None):
    return SimpleNamespace(returncode=(100 if err else 0) if code is None else code, stderr=err)


class PackageChecks(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.host = dict(replica=8, python_executable='/usr/bin/python3')
        self.now = 5.0
        self.clock = self.enterContext(patch.object(packages, 'time'))
        self.clock.monotonic.side_effect = lambda: self.now
        self.clock.sleep.side_effect = self.pause

    def pause(self, seconds):
        self.assertEqual(self.receipt()['status'], 'waiting')
        self.now += seconds

    def receipt(self, i=8):
        return json.loads((self.directory/'package-install'/f'{i}.json').read_bytes())

    def execute(self, *replies, timeout=900):
        self.connection = Mock()
        self.connection.command.side_effect = replies
        packages.install(self.connection, self.host, self.directory, align=True, timeout=timeout)

    def test_retries_only_the_contended_phase_and_shares_deadline(self):
        self.execute(response(INDEX), response(), response(FRONT), response())
        receipt = self.receipt()
        self.assertEqual(receipt['status'], 'completed')
        self.assertEqual([v['phase'] for v in receipt['attempts']], ['update']*2+['install']*2)
        self.assertEqual([v['code'] for v in receipt['attempts']], [100, 0, 100, 0])
        self.assertEqual([c.kwargs['timeout'] for c in self.connection.command.call_args_list],
                         [900, 897, 897, 892])
        self.assertEqual(receipt['elapsed_ms'], 8000)
        self.assertNotIn('perl', str(receipt))

    def test_exhaustion_and_deadline_are_terminal(self):
        with self.assertRaisesRegex(RuntimeError, 'package_lock'):
            self.execute(response(), response(FRONT), response(FRONT))
        self.assertEqual(len(self.receipt()['attempts']), 3)
        with self.assertRaisesRegex(RuntimeError, 'package_lock'):
            self.execute(*([response(INDEX)]*7))
        self.assertEqual(len(self.receipt()['attempts']), 7)
        with self.assertRaisesRegex(RuntimeError, 'deadline'):
            self.execute(response(INDEX), timeout=3)
        self.assertEqual(len(self.receipt()['attempts']), 1)
        with self.assertRaisesRegex(RuntimeError, 'timeout'):
            self.execute(subprocess.TimeoutExpired(['private-command'], 5))
        self.assertEqual(self.receipt()['status'], 'failed')

    def test_never_retry_ambiguous_or_permanent_errors(self):
        for err, code in [(INDEX, 255), (INDEX, 1), (FRONT, 100),
                          (INDEX + b'W: failed to fetch private-url', 100),
                          (INDEX + b'E: repository not signed', 100),
                          (INDEX + b'E: Permission denied', 100),
                          (b'E: Unable to lock directory /var/lib/apt/lists/', 100),
                          (b'E: Unable to locate package bad', 100),
                          (INDEX + b'x'*5000, 100), (b'', 100)]:
            with self.subTest(code=code), self.assertRaises(RuntimeError):
                self.execute(response(err, code))
            self.assertEqual(self.connection.command.call_count, 1)
            self.assertNotIn('private-url', str(self.receipt()))
            self.assertLess(len(str(self.receipt())), 600)
        self.clock.sleep.assert_not_called()

    def test_31_host_receipts_survive_failure_aggregation(self):
        def run(h):
            c = Mock()
            c.command.side_effect = [response(), response(b'E: repository not signed private-url')
                                     if h['replica'] == 8 else response()]
            packages.install(c, h, self.directory, align=True, timeout=900)
        with self.assertRaisesRegex(RuntimeError, 'repository_authentication') as err:
            all_ok([dict(self.host, replica=i) for i in range(31)], run, 'overlay preparation')
        self.assertNotIn('private-url', str(err.exception))
        for i in range(31):
            record = self.receipt(i)
            self.assertEqual(record['replica'], i)
            self.assertEqual(record['status'], 'failed' if i == 8 else 'completed')
        self.assertEqual(self.receipt()['attempts'][-1]['code'], 100)
        self.assertEqual(self.receipt()['attempts'][-1]['phase'], 'install')
        self.assertNotIn('private-url', str(self.receipt()))

    def test_guest_preserves_apt_status_and_requests_strict_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            apt = Path(tmp)/'apt-get'
            apt.write_text('#!/bin/sh\necho "$LC_ALL $*" >&2\nexit 100\n')
            apt.chmod(0o700)
            for phase, flag in [('update', 'APT::Update::Error-Mode=any'), ('install', 'DPkg::Lock::Timeout=120')]:
                p = subprocess.run([sys.executable, '-I', '-B', '-c', fleet_python.INSTALL, 'align', phase],
                                   env={'PATH': tmp}, capture_output=True, text=True)
                self.assertEqual(p.returncode, 100)
                self.assertTrue(p.stderr.startswith('C -o '+flag))
                self.assertIn(phase, p.stderr)
                self.assertEqual('wireguard-tools' in p.stderr, phase == 'install')


if __name__ == '__main__':
    unittest.main()

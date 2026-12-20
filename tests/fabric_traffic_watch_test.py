"""Offline checks using real pipes and fake Linux NIC counters. No SSH connections."""
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'benchmark'))
from bench import traffic_watch as tw


class TrafficWatchTest(unittest.TestCase):
    def add_hosts(self, count):
        for i in range(len(self.hosts), count):
            self.hosts.append(dict(replica=i, region='west' if i < 2 else 'east',
                                   ssh=f'root@192.0.2.{i+1}', network_interface='wg0',
                                   python_executable='/usr/bin/python3', identity_file='/fake/identity',
                                   known_hosts_file='/fake/known_hosts'))
            d = self.root / str(i)
            self.dirs.append(d)
            (d / 'eth0/device').mkdir(parents=True)
            (d / 'eth0/statistics').mkdir()
            (d / 'boot').write_text(f'00000000-0000-0000-0000-{i+1:012d}\n')
            (d / 'eth0/ifindex').write_text('2\n')
            (d / 'eth0/operstate').write_text('up\n')
            (d / 'eth0/statistics/rx_bytes').write_text('125000000\n')
            (d / 'eth0/statistics/tx_bytes').write_text('125000000\n')

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.receipt = self.root / 'traffic.jsonl'
        self.hosts, self.dirs = [], []
        self.add_hosts(4)
        self.procs = []
        self.commands = []
        self.scripts = {}
        popen = subprocess.Popen

        def local(command, **kwargs):
            i = len(self.commands)
            self.commands.append(command)
            argv = shlex.split(command[-1])
            worker = argv[-2].replace('/sys/class/net', '.').replace('/proc/sys/kernel/random/boot_id', 'boot')
            proc = popen([sys.executable, '-I', '-B', '-u', '-c',
                          self.scripts.get(i, worker), argv[-1]], cwd=self.dirs[i], **kwargs)
            self.procs.append(proc)
            return proc

        fake = patch.object(tw.subprocess, 'Popen', side_effect=local)
        fake.start()
        self.addCleanup(fake.stop)

    def tearDown(self):
        for proc in self.procs:
            self.assertIsNotNone(proc.poll())
            self.assertTrue(proc.stdin.closed and proc.stdout.closed)

    def watch(self, **options):
        return tw.TrafficWatch(self.hosts, 'eth0', self.receipt, **options)

    def test_fifty_persistent_sessions_join_ten_at_a_time(self):
        self.add_hosts(50)
        for i, host in enumerate(self.hosts):
            host["region"] = f'r{i//10}'
        with tw.TrafficWatch(self.hosts[:10], 'eth0', self.receipt) as watch:
            for count in range(10, 51, 10):
                if count > 10:
                    watch.extend(self.hosts[:count])
                row = watch.poll()
                self.assertEqual(len(row['hosts']), count)
                self.assertEqual(row['total_bytes'], 250_000_000 * count)
                self.assertEqual(len(self.commands), count)
            self.assertFalse(watch.poll()['joining'])
            # A long-running early region remains subject to all checks.
            (self.dirs[2] / 'eth0/statistics/tx_bytes').write_text('1')
            with self.assertRaisesRegex(RuntimeError, 'discontinuity'):
                watch.poll()

    def test_region_extension_must_preserve_all_pinned_hosts(self):
        with tw.TrafficWatch(self.hosts[:2], 'eth0', self.receipt) as watch:
            watch.poll()
            other = [dict(self.hosts[0], ssh='root@192.0.2.7'), *self.hosts[1:]]
            with self.assertRaisesRegex(ValueError, 'replace'):
                watch.extend(other)
            with self.assertRaisesRegex(RuntimeError, 'inactive'):
                watch.poll()

    def test_persistent_physical_interface_absolute_totals_and_receipts(self):
        with self.watch() as watch:
            first = watch.poll()
            self.assertEqual(first['total_bytes'], 1_000_000_000)
            self.assertEqual(first['traffic_fen'], 80)
            (self.dirs[0] / 'eth0/statistics/rx_bytes').write_text('125000001\n')
            second = watch.poll()
            self.assertEqual(second['traffic_fen'], 81)
            self.assertEqual(second['regions']['west']['total_bytes'], 500_000_001)
            self.assertEqual(second['rx_bytes'], 500_000_001)
            self.assertEqual(second['tx_bytes'], 500_000_000)
            self.assertEqual(second['sequence'], 2)
            self.assertGreater(second['monotonic_ns'], first['monotonic_ns'])
            self.assertEqual(len(self.commands), 4)
            for cmd in self.commands:
                self.assertIn('StrictHostKeyChecking=yes', cmd)
                self.assertEqual(shlex.split(cmd[-1])[-1], 'eth0')
            self.assertEqual([json.loads(s) for s in self.receipt.read_text().splitlines()], [first, second])
            self.assertEqual(self.receipt.stat().st_mode & 0o777, 0o600)
            self.assertNotIn('identity', self.receipt.read_text())
        with self.assertRaises(FileExistsError), self.watch():
            self.fail('a previous receipt must not be overwritten')

    def test_counter_reset_fails_even_when_aggregate_increases(self):
        with self.watch() as watch:
            watch.poll()
            (self.dirs[1] / 'eth0/statistics/tx_bytes').write_text('0')
            (self.dirs[2] / 'eth0/statistics/tx_bytes').write_text('900000000')
            with self.assertRaisesRegex(RuntimeError, 'discontinuity'):
                watch.poll()
            with self.assertRaisesRegex(RuntimeError, 'inactive'):
                watch.poll()
        self.assertEqual(len(self.receipt.read_text().splitlines()), 1)

    def test_reboot(self):
        with self.watch() as watch:
            watch.poll()
            (self.dirs[3] / 'boot').write_text('00000000-0000-0000-0000-000000000009')
            with self.assertRaisesRegex(RuntimeError, 'discontinuity'):
                watch.poll()

    def test_unresponsive_worker(self):
        self.scripts[1] = 'import time; time.sleep(30)'
        with self.watch(startup_s=0.15) as watch, self.assertRaises(TimeoutError):
            watch.poll()

    def test_missing_device(self):
        (self.dirs[3] / 'eth0/device').rmdir()
        with self.watch() as watch, self.assertRaises((RuntimeError, BrokenPipeError)):
            watch.poll()
        self.assertEqual(self.receipt.read_text(), '')

    def test_duplicate_boot_id(self):
        (self.dirs[2] / 'boot').write_text((self.dirs[0] / 'boot').read_text())
        with self.watch() as watch, self.assertRaisesRegex(RuntimeError, 'duplicate'):
            watch.poll()

    def test_stale_monitor(self):
        with self.watch(max_gap_s=0) as watch:
            watch.poll()
            with self.assertRaisesRegex(TimeoutError, 'gap'):
                watch.poll()

    def test_failed_receipt(self):
        with self.watch() as watch:
            with patch.object(tw.os, 'fsync', side_effect=OSError('disk')), self.assertRaises(OSError):
                watch.poll()
            with self.assertRaisesRegex(RuntimeError, 'inactive'):
                watch.poll()

    def test_partial_startup_and_bad_inventory(self):
        with self.assertRaises(ValueError):
            tw.TrafficWatch(self.hosts * 2, 'eth0', self.receipt)
        self.hosts[2]['ssh_compression'] = 'bad'
        with self.assertRaises(ValueError), self.watch():
            self.fail('partial startup must fail')
        self.assertEqual(len(self.procs), 2)

    def test_replay_bad_interface_stale_clock_and_invalid_counter(self):
        line = b'challenge 00000000-0000-0000-0000-000000000001 2 4 6 7\n'
        first = tw._sample(line, b'challenge', None)
        for bad in (line.replace(b'challenge', b'stale'), line,
                    line.replace(b'2 4 6 7', b'3 4 6 8'), line.replace(b'2 4 6 7', b'2 -1 6 8'),
                    line.replace(b'2 4 6 7', b'2 18446744073709551616 6 8')):
            with self.assertRaises(RuntimeError):
                tw._sample(bad, b'challenge', first)


if __name__ == '__main__':
    unittest.main()

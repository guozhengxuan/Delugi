"""Local checks of export and replay. No trial hosts, credentials or timers."""
from collections import deque
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import cohort_store
import delugi_origin as origin
import observer_receipts
import run_sustained


def workload(rate, nodes=31):
    return dict(instance=[11]*32, addresses=[None]*nodes, observer_mode='full',
                sustained=dict(warmup_ms=15_000, measurement_ms=30_000, total_rate=rate,
                               useful_bytes=25, global_arrivals=True))


class Guest:
    def __init__(self, config, streams=None):
        self.config = config
        self.commands = deque(maxlen=1)
        self.traffic = {0: {}}
        self.streams = streams or {}
        self.visited = []

    def archive_record(self, record):
        self.visited.append(record['reply']['data']['external_cohort_page']['offset'])

    def request(self, replica, command, *, offset, limit):
        rows = self.streams[command]
        end = min(offset + limit, len(rows))
        page = dict(replica=replica, entries=rows[offset:end], total=len(rows), elapsed_us=48_000_000,
                    next_offset=end if end < len(rows) else None, manifest=None)
        record = dict(reply=dict(data=page))
        self.commands.append(record)
        return record


class FrozenEvidence(unittest.TestCase):
    def test_remote_watchdog_includes_warmup_and_full_committee_output(self):
        for rate, expected in ((75_000, 1_190_000), (500_000, 3_590_000)):
            config = workload(rate)
            old = json.dumps(config)
            self.assertEqual(sum(observer_receipts.configured_counts(config).values()), 45*rate)
            self.assertEqual(run_sustained.observer_runtime_ms(config, 5, remote=True, accounting=True), expected)
            self.assertEqual(run_sustained.observer_runtime_ms(config, 5, remote=False, accounting=True), expected)
            self.assertEqual(run_sustained.observer_runtime_ms(config, 5, remote=False, accounting=False), 75_000)
            self.assertEqual(json.dumps(config), old)
        config['sustained']['measurement_ms'] = 360_000
        self.assertEqual(run_sustained.observer_runtime_ms(config, 5, remote=True, accounting=True), 3_700_000)
        config['sustained']['measurement_ms'] = 3_700_000
        with self.assertRaisesRegex(ValueError, 'lifetime'):
            run_sustained.observer_runtime_ms(config, 5, remote=True, accounting=True)

    def test_real_page_counts_and_slow_but_advancing_export(self):
        # Virtual 100 ms/page from process age 56 s. Both former failure
        # offsets (2,838,528 and 3,203,072) lie inside these streams.
        for rows in (3_374_997, 22_500_000):
            clock = [56.0]
            guest = Guest(workload(75_000))
            def read(replica, command, *, offset, limit):
                clock[0] += .1
                size = min(limit, rows-offset)
                page = dict(entries=[{}]*size, total=rows,
                            next_offset=offset+size if offset+size < rows else None)
                return dict(reply=dict(data=page))
            guest.request = read
            with patch.object(origin.time, 'monotonic', lambda: clock[0]):
                reader = origin._FrozenReader(guest, rows)
                for offset in range(0, rows, 1024):
                    reader.request(0, 'outputs', offset=offset, limit=1024)
                stats = reader.stats()
                self.assertEqual(stats['pages'], (rows+1023)//1024)
                self.assertGreater(clock[0], 375)
                self.assertLess(stats['elapsed_s'], stats['hard_limit_s'])

    def test_stall_and_hard_deadline_are_independent(self):
        clock = [0]
        guest = Guest(workload(75_000), dict(outputs=[{}]*10))
        with patch.object(origin.time, 'monotonic', lambda: clock[0]):
            reader = origin._FrozenReader(guest, 3_375_000)
            for offset in range(8):
                clock[0] += 110
                reader.request(0, 'outputs', offset=offset, limit=1)
            clock[0] += 25
            with self.assertRaisesRegex(TimeoutError, 'deadline'):
                reader.request(0, 'outputs', offset=8, limit=1)
            reader = origin._FrozenReader(guest, 3_375_000)
            guest.request = lambda *a, **kw: dict(reply=dict(data={'finishing':True}))
            clock[0] += 90
            reader.request(0, 'causal_trace', offset=0, limit=1)
            clock[0] += 31
            with self.assertRaisesRegex(TimeoutError, 'stalled'):
                reader.request(0, 'causal_trace', offset=0, limit=1)

    def test_prefetch_is_byte_identical_ordered_and_rejects_tampering(self):
        streams = dict(cohort=[], outputs=[dict(id=i, text='测"试') for i in range(2150)], batches=[])
        snapshot = dict(load=dict(start_elapsed_us=0), executed_count=2150, elapsed_us=47_000_000)
        with tempfile.TemporaryDirectory() as directory:
            guest = Guest(workload(75_000), streams)
            serial = cohort_store.collect_sharded(guest, {0:snapshot}, Path(directory)/'serial', 15, 30)
            guest.visited.clear()
            info = origin.collect_shard(Path(directory)/'config.json', guest, 0, snapshot, 47_000_000)
            self.assertEqual(info['index_sha256'], serial.index_sha256)
            self.assertEqual(info['export']['pages'], 5)
            self.assertEqual(guest.visited, [0, 0, 1024, 2048, 0])
            archive = cohort_store.ShardedArchive(Path(directory)/'local-cohorts/index.json')
            self.assertEqual(list(archive.rows(0,'outputs')), streams['outputs'])
            page = archive.root/'replica-0/outputs-00000001.json'
            raw = page.read_bytes()
            self.assertEqual(raw, (json.dumps(json.loads(raw), separators=(',', ':'))+'\n').encode())
            page.write_bytes(raw[:-1])
            with self.assertRaisesRegex(ValueError, 'digest'):
                list(archive.rows(0,'outputs'))

    def test_secondary_page_errors_cannot_publish_an_index(self):
        guest = Guest(workload(75_000), dict(cohort=[], outputs=[{}]*1025, batches=[]))
        real = guest.request
        def request(*args, **kwargs):
            if kwargs['offset']:
                raise RuntimeError('broken guest')
            return real(*args, **kwargs)
        guest.request = request
        snapshot = dict(load=dict(start_elapsed_us=0), executed_count=1025, elapsed_us=47_000_000)
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, 'broken guest'):
                origin.collect_shard(Path(directory)/'config.json', guest, 0, snapshot, 47_000_000)
            self.assertFalse((Path(directory)/'local-cohorts/index.json').exists())

    def test_capped_first_output_credit(self):
        output = dict(origin=0, id=[1]*32, materialized_us=500, useful_bytes=25, exact_batch_id=[2]*32)
        with closing(sqlite3.connect('')) as db:
            own = origin._OutputIndex(db, [dict(output,origin=1,materialized_us=400),
                                          output, dict(output,materialized_us=600)], 0)
            binding = {}
            self.assertEqual(list(origin._credit_rows([output.copy()], own, 500, binding)), [output])
            self.assertEqual(binding['after_cap'], 0)
            self.assertIsNone(list(origin._credit_rows([output.copy()], own, 499, binding))[0]['materialized_us'])
            self.assertEqual(binding['after_cap'], 1)
            with self.assertRaisesRegex(ValueError, 'credit'):
                list(origin._credit_rows([dict(output, materialized_us=600)], own, 700, binding))

    def test_warmup_and_verifier_binding(self):
        cfg = workload(4, nodes=4)
        cfg['sustained'].update(warmup_ms=1000, measurement_ms=1000)
        requests = [dict(id=[j]*32, origin=0, sequence=j, useful_bytes=25, scheduled_us=j*10**6,
                         admitted_us=j*10**6+10, materialized_us=j*10**6+20) for j in range(2)]
        streams = dict(cohort=requests, outputs=[dict(r, exact_batch_id=[3]*32) for r in requests],
                       batches=[dict(exact_batch_id=[3]*32, payload_bytes=90, materialized_us=1_000_020)])
        snapshot = dict(load=dict(start_elapsed_us=0), executed_count=2, elapsed_us=2_000_001)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'config.json'
            path.write_text(json.dumps(cfg))
            info = origin.collect_shard(path, Guest(cfg, streams), 0, snapshot, snapshot['elapsed_us'])
            verified = dict(verified_replica=0, signed_manifests=1, verified_requests=2,
                            index_sha256=info['index_sha256'])
            with patch('subprocess.check_output', return_value=json.dumps(verified)) as verifier:
                report = origin.verify_shard(path, 'node', 0)['report']
                self.assertIn('--verify-workload-shard', verifier.call_args.args[0])
                self.assertEqual(report['warmup']['completed'], 1)
                self.assertEqual(report['completed'], 1)
                self.assertEqual(report['elapsed_us'], 10)
            verified['index_sha256'] = '0'*64
            with patch('subprocess.check_output', return_value=json.dumps(verified)):
                with self.assertRaisesRegex(ValueError, 'verifier'):
                    origin.verify_shard(path, 'node', 0)


if __name__ == '__main__':
    unittest.main()

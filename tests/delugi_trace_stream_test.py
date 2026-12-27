import hashlib
import json
import os
from collections import Counter
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import delugi_origin as origin
import latency_decomposition as detail


def event(kind, at, **data):
    return dict(event=kind, at_us=at, round=7, detail=data)


class Controller:
    def __init__(self):
        self.commands = []
        self.traffic = {0: {}}
        self.config = dict(instance=[1]*32, addresses=['localhost:8000'],
                           causal_trace=dict(max_events=2, detail_stride=1),
                           sustained=dict(warmup_ms=0, measurement_ms=1000, total_rate=1, useful_bytes=25))
        self.events = [
            event('run_context', 0, instance=self.config['instance']),
            event('batch_sealed', 2, exact_batch_id='b'),
            event('proposal_validated', 3, digest='d'),
            event('classified', 4, status={'Commit': 'd'}),
            event('prefix_release', 5, digest='d'),
            event('payload_ready', 6, producer=0),
            event('batch_materialized', 7, exact_batch_id='b', producer=0),
            dict(event('proposal_verify', 3, path='ingest'), start_us=1),
            dict(event('input_construct', 2), start_us=1),
        ]
        self.rows = {
            'cohort': [dict(origin=0, id='tx', sequence=0, scheduled_us=0, admitted_us=1,
                            batch_ready_us=2, materialized_us=8, useful_bytes=25)],
            'outputs': [dict(origin=0, id='tx', exact_batch_id='b', materialized_us=8, useful_bytes=25)],
            'batches': [dict(exact_batch_id='b', materialized_us=7, payload_bytes=40)]
        }
        self.change = lambda page: None

    def request(self, replica, kind, offset, limit):
        if kind == 'causal_trace':
            if any(r['type'] == kind for r in self.commands):
                raise AssertionError('controller retained an earlier trace page')
            end = min(offset + 2, len(self.events))
            page = dict(schema='delugi-causal-trace-v2', replica=replica, offset=offset,
                        next_offset=end if end < len(self.events) else None,
                        events=self.events[offset:end], dropped=0, total=len(self.events),
                        counts=dict(Counter(e['event'] for e in self.events)), run_error=None,
                        detail_width=1, **self.config['causal_trace'])
            self.change(page)
        else:
            page = dict(replica=replica, entries=self.rows[kind], total=len(self.rows[kind]), next_offset=None,
                        elapsed_us=getattr(self, 'elapsed_us', 1_500_000), manifest={'body': {'instance': self.config['instance']}})
        record = dict(type=kind, reply=dict(data=page))
        self.commands.append(record)
        return record

    def archive_record(self, record):
        pass


class TraceStream(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.c = Controller()
        self.path = self.root / 'local-trace.jsonl'

    def test_private_spool_replay_and_direct_guest_match(self):
        pin = detail.spool_trace(self.c, 0, self.path)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.c.commands)
        with self.assertRaises(FileExistsError):
            detail.spool_trace(self.c, 0, self.path)
        with detail.replay_trace(self.path, 0, self.c.config) as trace:
            self.assertIs(iter(trace['events']), trace['events'])
            self.assertGreater(trace['total'], trace['max_events'])
            self.assertEqual(list(trace['events']), self.c.events)
        self.assertEqual(trace['sha256'], pin)
        report = origin.guest(self.c, 0, self.c.config['instance'], 0, 1_000_000)
        self.assertEqual((report['covered'], report['total_us']), (1, 7))
        self.assertEqual(set(report['role_timing']), {'proposal_verify', 'availability_generate'})

    def test_local_export_compatible_with_materialized_reader(self):
        # Force an event to cross read boundaries, including a delimiter in a string.
        self.c.events[-1]['detail']['note'] = '☀],"events":['*10_000
        file, = detail.collect(self.c, [0], self.root / 'local')['files']
        raw = Path(file['path']).read_bytes()
        self.assertEqual(file['sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(json.loads(raw), detail.read_trace(self.c, 0))
        with detail.collected_trace(file['path'], file['sha256']) as trace:
            self.assertEqual(list(trace['events']), self.c.events)
        with detail.collected_trace(file['path'], file['sha256']) as trace:
            report = origin.reduce_origin(0, self.c.config['instance'], 0, 1_000_000, trace,
                                          self.c.rows['cohort'], self.c.rows['outputs'])
        self.assertEqual(report['covered'], 1)
        self.assertFalse(self.c.commands)

    def test_local_export_requires_complete_file_and_matching_digest(self):
        file, = detail.collect(self.c, [0], self.root / 'local')['files']
        path = Path(file['path'])
        raw = path.read_bytes()
        for data in (raw[:-1], raw + b'\n', raw.replace(b'"total":9', b'"total":11'),
                     raw.replace(b'"at_us":7', b'"at_us":8')):
            path.write_bytes(data)
            with self.assertRaises(ValueError):
                with detail.collected_trace(path, file['sha256']) as trace:
                    list(trace['events'])

    def test_collection_rejects_invalid_pages_without_partial_spool(self):
        changes = [
            lambda p: p.update(next_offset=1),
            lambda p: p.update(offset=True),
            lambda p: p.update(replica=1),
            lambda p: p.update(dropped=1),
            lambda p: p.update(run_error='failed'),
            lambda p: p.update(detail_stride=2),
            lambda p: p.update(events=[]),
            lambda p: p['counts'].update(other=p['counts'].pop('batch_materialized')),
            lambda p: p.update(total=0) if p['offset'] else None,
        ]
        for change in changes:
            with self.subTest(change=change):
                self.c.change = change
                with self.assertRaises(ValueError):
                    detail.spool_trace(self.c, 0, self.path)
                self.assertFalse(self.path.exists())
        self.c = Controller()
        self.c.events[0]['detail']['instance'] = [9]*32
        with self.assertRaisesRegex(ValueError, 'different runs'):
            detail.spool_trace(self.c, 0, self.path)

    def test_replay_rejects_partial_consumption_and_modified_bytes(self):
        detail.spool_trace(self.c, 0, self.path)
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            with detail.replay_trace(self.path, 0, self.c.config) as trace:
                next(trace['events'])
        raw = self.path.read_bytes()
        for changed in (raw[:-1], raw + b'\n', raw.replace(b'"at_us":7', b'"at_us":8'),
                        raw.splitlines(keepends=True)[0]):
            self.path.write_bytes(changed)
            with self.assertRaises(ValueError):
                with detail.replay_trace(self.path, 0, self.c.config) as trace:
                    list(trace['events'])
        with patch.object(detail, 'TRACE_PAGE_BYTES', 16), self.assertRaisesRegex(ValueError, 'oversized'):
            with detail.replay_trace(self.path, 0, self.c.config):
                pass

    def test_shard_warmup_and_unfinished_full_drain(self):
        for delta in (-1, 0, 300):
            with self.subTest(delta=delta):
                self.c = Controller()
                self.c.config['sustained'].update(warmup_ms=1000)
                self.c.elapsed_us = 7_000_000 + delta
                self.c.rows['cohort'].append(dict(origin=0, id='unfinished', sequence=1, useful_bytes=25,
                    scheduled_us=1_000_000, admitted_us=1_000_001, materialized_us=None))
                path = self.root / str(delta) / 'config.json'
                path.parent.mkdir()
                path.write_text(json.dumps(self.c.config))
                snapshot = dict(load=dict(start_elapsed_us=0), elapsed_us=self.c.elapsed_us, executed_count=1)
                collected = origin.collect_shard(path, self.c, 0, snapshot, self.c.elapsed_us)
                verified = dict(verified_replica=0, verified_requests=2, signed_manifests=1,
                                index_sha256=collected['index_sha256'])
                with patch('subprocess.check_output', return_value=json.dumps(verified).encode()):
                    if delta < 0:
                        with self.assertRaisesRegex(ValueError,'premature'):
                            origin.verify_shard(path, 'node', 0)
                        continue
                    shard = origin.verify_shard(path, 'node', 0)
                report = shard['report']
                self.assertEqual(report['drain_us'], 5_000_000)
                self.assertEqual((report['scheduled'], report['admitted'], report['completed']), (1,1,0))
                self.assertEqual(report['warmup']['completed'], 1)
                self.assertEqual(shard['stages']['completed'], 0)

    def test_shard_pins_trace_hash_across_shutdown(self):
        config = self.root / 'config.json'
        config.write_text(json.dumps(self.c.config))
        snapshot = dict(load=dict(start_elapsed_us=0), elapsed_us=1_500_000, executed_count=1)
        collected = origin.collect_shard(config, self.c, 0, snapshot, snapshot['elapsed_us'])
        verified = dict(verified_replica=0, verified_requests=1, signed_manifests=1,
                        index_sha256=collected['index_sha256'])
        with patch('subprocess.check_output', return_value=json.dumps(verified).encode()) as native:
            shard = origin.verify_shard(config, 'node', 0)
            self.assertIn('--verify-workload-shard', native.call_args.args[0])
        self.assertEqual(shard['stages']['covered'], 1)
        self.assertEqual(shard['report']['binding']['trace_sha256'], collected['trace_sha256'])
        collected['trace_sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError, 'substituted Delugi trace'):
            origin.finish_shards(dict(shards={0: collected}), self.c.config, {0: shard})


@unittest.skipUnless(os.environ.get('DELUGI_TRACE_BINARY'), 'requires built Delugi replica and loopback TCP')
class FrozenReplicaIntegration(unittest.TestCase):
    def test_replica_shards_match_local_replay_with_tiny_buffers(self):
        self.check_both(0)

    def test_warmup_and_preconnect_match_local_and_replica_shards(self):
        self.check_both(1)

    def check_both(self, warmup):
        import run_sustained
        binary = Path(os.environ['DELUGI_TRACE_BINARY']).resolve()
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        pins = {}
        collect = run_sustained.collect_sharded

        def collect_both(controller, snapshots, *args, frozen_at, **kwargs):
            # Use the same frozen run for the private VM and local collector paths.
            for i, snapshot in snapshots.items():
                path = root / str(i) / 'config.json'
                path.parent.mkdir()
                path.write_text(json.dumps(controller.config))
                pins[i] = origin.collect_shard(path, controller, i, snapshot, frozen_at[i])
            return collect(controller, snapshots, *args, frozen_at=frozen_at, **kwargs)

        with patch.object(run_sustained, 'collect_sharded', collect_both):
            trial = run_sustained.run_trial(
                binary, root/'local', 2000, warmup, 1, nodes=4, useful_bytes=25, global_arrivals=True,
                transport={'preconnect': True} if warmup else {},
                bound_ms=100, drain_seconds=5, ordering_mode='recovery', compact_vote=True,
                causal_trace=dict(detail_stride=1, max_events=128))
        self.assertEqual(trial['status'], 'passed', trial.get('error'))
        self.assertTrue(trial['cohort_authentication']['verified'])
        self.assertEqual(len(pins), 4)
        self.assertTrue(all(f['events'] > 128 and not f['dropped'] for f in trial['causal_trace']['files']))
        for file, stage in zip(trial['causal_trace']['files'], trial['origin_stages']):
            storage = stage['trace_storage']
            self.assertEqual(storage['events'], file['events'])
            self.assertGreater(storage['bytes'], 0)
            self.assertGreaterEqual(storage['backpressure_us'], 0)
        config = json.loads(Path(trial['config']).read_text())
        shards = {i: origin.verify_shard(root / str(i) / 'config.json', binary, i) for i in pins}
        merged = dict(shards=pins, observer_receipt=trial['observer_receipt'])
        origin.finish_shards(merged, config, shards)
        for field in ('scheduled', 'admitted', 'completed'):
            self.assertEqual(merged['cohort'][field], trial['cohort'][field])
        self.assertEqual(merged['origin_stages'], trial['origin_stages'])
        if warmup:
            self.assertEqual(merged['cohort']['warmup'], trial['cohort']['warmup'])
            for field in ('admission_tps','unique_completion_tps','completion_count','stability'):
                self.assertEqual(merged['cohort']['window'][field], trial['cohort']['window'][field])


if __name__ == '__main__':
    unittest.main()

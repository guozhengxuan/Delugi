"""Reproduce overlarge n31 trial receipts and replay them without a provider."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aliyun_eight_execution_test as fixture
from trial_failure_continuation_test import mark
from bench.logs import LogParser, ParseError
import campaign_execute as engine
import replica_evidence
import trial_storage as store


def prefix_reports():
    reference = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(200)]
    rows = []
    for i in range(31):
        row = dict(origin=i, prefix=reference[:200-i] if i else [])
        rows.append(dict(row, sha256=replica_evidence.fingerprint(row)))
    return rows


class AdmissionStats(unittest.TestCase):
    def test_admission_totals_and_per_peer_credit(self):
        import sweep_results
        read = sweep_results._raptr_admission
        self.assertEqual(read([{}], 1), {})
        empty = dict(waiting_bytes=0, waiting_frames=0, peak_bytes=0, peak_frames=0,
                     deferred=0, resumed=0, refused=0, refused_payload_bytes=0)
        rows = []
        for i in range(2):
            peers = [dict(empty) for _ in range(2)]
            peers[1-i].update(waiting_bytes=30, waiting_frames=1, peak_bytes=40,
                              peak_frames=2, deferred=5, resumed=4, refused=i, refused_payload_bytes=i*10)
            record = dict(origin=i, batch_admission=dict(
                per_peer_pending_bytes=40, per_peer_pending_frames=10, local_waits=2, peers=peers))
            rows.append(dict(record, sha256=replica_evidence.fingerprint(record)))
        measured = read(rows, 2)
        self.assertEqual(measured['qs_batch_refused'], 1)
        self.assertEqual(measured['qs_batch_refused_payload_bytes'], 10)
        self.assertEqual(measured['qs_batch_local_waits'], 4)
        self.assertEqual(measured['qs_batch_peak_bytes'], 40)
        self.assertEqual(measured['qs_batch_waiting_frames'], 2)
        with self.assertRaises(ValueError):
            read(rows[:1], 2)
        for name, value in [('peak_bytes', 41), ('refused', True), ('resumed', 3)]:
            copy = json.loads(json.dumps(rows))
            copy[1]['batch_admission']['peers'][0][name] = value
            with self.assertRaisesRegex(ValueError, 'binding'):
                read(copy, 2)
            del copy[1]['sha256']
            copy[1]['sha256'] = replica_evidence.fingerprint(copy[1])
            with self.assertRaises(ValueError):
                read(copy, 2)


class Storage(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'result.json'

    def test_overlap_preserves_every_report_and_does_not_hide_divergence(self):
        value = dict(status='completed', replica_evidence=prefix_reports())
        engine._save_trial_result(self.path, value)
        root = json.loads(self.path.read_bytes())
        self.assertIn(store.PREFIX, root)
        self.assertLess(self.path.stat().st_size, len(json.dumps(value)) // 5)
        record = engine.read_trial_result(self.path, engine.prep.sha(self.path))
        self.assertEqual(record, value)
        for r in record['replica_evidence']:
            self.assertEqual(r.pop('sha256'), replica_evidence.fingerprint(r))
        value['replica_evidence'][3]['prefix'][4] = 'e' * 64
        engine._save_trial_result(self.path, value)
        self.assertNotIn(store.PREFIX, json.loads(self.path.read_bytes()))
        self.assertEqual(engine.read_trial_result(self.path, engine.prep.sha(self.path)), value)

    def test_malformed_lengths_and_external_references_are_never_accepted(self):
        value = dict(replica_evidence=prefix_reports())
        packed = store._pack(value)
        for n in (-1, True, 200, 1.0):
            packed[store.PREFIX][1][0] = n
            self.path.write_text(json.dumps(packed))
            with self.assertRaises(ValueError):
                engine.read_trial_result(self.path, engine.prep.sha(self.path))
        for key in (store.PARTS, store.PREFIX):
            with self.assertRaises(ValueError):
                engine._save_trial_result(self.path, {key:'untrusted'})

    def test_generic_chunks_authenticate_reordered_missing_changed_and_linked_bytes(self):
        with patch.multiple(store, FILE_BYTES=4096, PART_BYTES=2048):
            value = dict(details='abcde'*8000, status='completed', empty=None)
            engine._save_trial_result(self.path, value)
            digest = engine.prep.sha(self.path)
            root = json.loads(self.path.read_bytes())
            self.assertEqual(engine.read_trial_result(self.path, digest), value)
            parts = root[store.PARTS]
            # A duplicate digest can share immutable storage within this trial.
            self.assertLess(len(set(parts)), len(parts))
            side = self.path.with_name('trial-' + parts[0] + '.part')
            self.assertFalse(self.path.stat().st_mode & 0o077)
            self.assertFalse(side.stat().st_mode & 0o077)
            original = self.path.read_bytes()
            parts[0], parts[1] = parts[1], parts[0]
            self.path.write_text(json.dumps(root))
            with self.assertRaises(ValueError):
                engine.read_trial_result(self.path, digest)
            self.path.write_bytes(original)
            parts[0], parts[1] = parts[1], parts[0]
            data = side.read_bytes()
            for bad in (b'a', b'z'*len(data)):
                side.write_bytes(bad)
                with self.assertRaises(ValueError):
                    engine.read_trial_result(self.path, digest)
                with self.assertRaises(ValueError):
                    engine._save_trial_result(self.path, value)
            side.unlink()
            with self.assertRaises(OSError):
                engine.read_trial_result(self.path, digest)
            side.symlink_to(self.path)
            with self.assertRaises(ValueError):
                engine.read_trial_result(self.path, digest)
            for invalid in ('../file', 'd'*65, None):
                parts[0] = invalid
                self.path.write_text(json.dumps(root))
                with self.assertRaises(ValueError):
                    engine.read_trial_result(self.path, engine.prep.sha(self.path))

    def test_all_profiles_take_same_storage_path_without_tcp_observation(self):
        with patch.multiple(store, FILE_BYTES=4096, PART_BYTES=2048):
            for p in engine.contract.ALL_PROTOCOLS:
                if p in ('delugi', 'raptr'):
                    pub = dict(hosts=list(range(31)))
                else:
                    pub = dict(inventory=dict(hosts=list(range(31))))
                value = dict(protocol=p, status='completed', detail='A'*30000)
                with self.subTest(protocol=p), patch.object(engine, '_run_published', return_value=value):
                    engine.run_published(dict(protocol=p, nodes=31, effective={}, requested={}),
                                         pub, self.path.parent, {})
                    self.assertLessEqual(self.path.stat().st_size, 4096)
                    self.assertEqual(engine.read_trial_result(self.path, engine.prep.sha(self.path)), value)


class ContinueAfterLargeTrial(unittest.TestCase):
    def setUp(self):
        self.f = fixture.EightTrials()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        params = json.loads((fixture.ROOT / 'benchmark/parameters.monitored-n31-eight.example.json').read_bytes())
        protocols = ['raptr', 'autobahn', 'commit-moonshot', 'simpleit-mempool', 'mysticeti-c']
        params['node']['protocol_options']['mysticeti-c'] = dict(startup_seconds=10)
        params['node']['protocol_options'].pop('delugi', None)
        params['bench'].update(protocols=protocols, rate=[75_000],
                               schedule=[dict(protocol=p, rate=75_000) for p in protocols])
        self.f.plan = fixture.run_sweep.plan_for(params)
        self.protocols = protocols
        self.f.failure = {1: mark('raptr', 'workload')}

    def run_and_replay(self):
        state = self.f.execute()
        self.assertEqual(state['status'], 'completed_with_failures', state.get('error'))
        self.assertEqual([p for p, _, _ in self.f.calls], self.protocols)
        self.assertEqual(self.f.events[-1], ('release', 31, 5, 31))
        self.assertEqual(self.f.execute()['status'], state['status'])
        self.assertEqual(len(self.f.calls), 5)
        self.assertEqual([r['status'] for r in LogParser(self.f.output).rows],
                         [r['status'] for r in state['rows']])
        return state['rows']

    def test_raptr_failure_then_large_autobahn_then_three_more_trials(self):
        data = fixture.synthetic_result('autobahn', 75000)
        data.update(replica_evidence=prefix_reports(), diagnostics='abcd'*100_000)
        self.f.failure[2] = mark('autobahn', 'postprocess', data)
        with patch.multiple(store, FILE_BYTES=128*1024, PART_BYTES=64*1024):
            rows = self.run_and_replay()
            self.assertEqual([r['status'] for r in rows], ['failed'] + ['completed']*4)
            path = Path(rows[1]['result']['path'])
            self.assertIn(store.PARTS, json.loads(path.read_bytes()))
            self.assertEqual(rows[1]['metrics']['completed'], 2_250_000)
            next(path.parent.glob('trial-*.part')).write_bytes(b'changed')
            with self.assertRaises(ParseError):
                LogParser(self.f.output)
            with self.assertRaises(ValueError):
                self.f.execute()
            self.assertEqual(len(self.f.calls), 5)

    def test_storage_exhaustion_records_a_failed_cell_without_metrics(self):
        data = fixture.synthetic_result('autobahn', 75000)
        data['unexpected_large_field'] = 'x'*600_000
        self.f.failure[2] = mark('autobahn', 'postprocess', data)
        with patch.object(store, 'DOCUMENT_BYTES', 500_000):
            rows = self.run_and_replay()
        self.assertEqual([r['status'] for r in rows], ['failed', 'failed']+['completed']*3)
        self.assertIsNone(rows[1]['metrics'])
        self.assertIn('storage budget', rows[1]['error'])

    def test_cannot_skip_a_trial_whose_cleanup_is_unconfirmed(self):
        data = fixture.synthetic_result('autobahn', 75000)
        data['unexpected_large_field'] = 'x'*600_000
        self.f.failure[2] = data
        with patch.object(store, 'DOCUMENT_BYTES', 500_000):
            state = self.f.execute()
        self.assertEqual(state['status'], 'failed')
        self.assertEqual([p for p, _, _ in self.f.calls], self.protocols[:2])
        self.assertEqual(self.f.events[-1], ('release', 31, 2, 31))


if __name__ == '__main__':
    unittest.main()

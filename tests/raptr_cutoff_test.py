"""Raptr origin accounting across input close, output cutoff and archive freeze."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import traceback
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import common_cloud_worker as worker
import common_sustained_remote as remote
import replica_evidence
import run_raptr_sustained as runner


class LiveDiskSample(unittest.TestCase):
    def test_rotated_spool_is_not_a_missing_signed_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            journal = root/'requests.jsonl'
            journal.write_bytes(b'{}\n')
            spool = root/'requests.spool'
            spool.write_bytes(b'1234')
            with self.assertRaisesRegex(RuntimeError, 'disk envelope'):
                runner.native.sampled_run_bytes(root, 6)
            spool.unlink()
            # A real directory enumeration can outlive the files it returned.
            with patch.object(Path, 'rglob', return_value=[spool, journal]):
                self.assertEqual(runner.native.sampled_run_bytes(root, 3), 3)
                with self.assertRaisesRegex(RuntimeError, 'disk envelope'):
                    runner.native.sampled_run_bytes(root, 2)
                with patch.object(Path, 'lstat', side_effect=PermissionError):
                    with self.assertRaises(PermissionError):
                        runner.native.sampled_run_bytes(root, 3)
            spool.symlink_to(journal)
            with self.assertRaisesRegex(ValueError, 'symlink'):
                runner.native.sampled_run_bytes(root, 7)


class Cutoff(unittest.TestCase):
    ledger = dict(window_start_us=100, window_end_us=30_000_100, observed_us=35_000_100,
                  collected_us=35_000_120, batch_ready_available=False,
                  batch_ready_precedes_materialization=False)

    def request(self, seq=0, **overrides):
        row = dict(sequence=seq, request_id=f'{seq:064x}', useful_bytes=25,
                   planned_us=100+seq*620, admitted_us=None, rejected_us=None,
                   first_materialized_us=None, own_batch_ready_us=None, cancelled_us=None)
        return runner.cohort_request(dict(row, **overrides), 0, self.ledger)

    def test_large_origin_cancelled_after_measurement_and_after_cutoff(self):
        # Largest shard for 31 replicas, 50k aggregate for 30s.
        n = (50_000*30 + 30)//31
        def requests():
            yield self.request(0, rejected_us=101)
            yield self.request(1, admitted_us=721, first_materialized_us=722)
            yield self.request(2, admitted_us=1341)
            for i in range(3, n):
                yield self.request(i, cancelled_us=35_000_100 + i % 21)
        report = replica_evidence.summarize('raptr','run',0,self.ledger,requests(),[],
                                             binding='receipt',size=25,count=n)
        cohort = replica_evidence.merge([report], 'raptr', 'run', [n], 30_000_000, 25)
        self.assertEqual(cohort['scheduled'], 48388)
        self.assertEqual(cohort['unadmitted'], n-2)
        self.assertEqual(cohort['rejected'], 1)
        self.assertEqual(cohort['admitted_unfinished'], 1)
        self.assertEqual(cohort['completed'], 1)
        self.assertEqual(sum(x['rejected'] for x in cohort['window']['stability']['intervals']), 1)

    def test_only_cancellation_can_cross_input_end(self):
        for t in (30_000_100,35_000_100,35_000_101,35_000_120):
            self.assertIsNone(self.request(cancelled_us=t)['rejected_us'])
            with self.assertRaises(ValueError):
                self.request(rejected_us=t)
        for t in (False,30_000_099,35_000_121,35_000_101.0):
            with self.assertRaises(ValueError):
                self.request(cancelled_us=t)
        for k in ('rejected_us','admitted_us','first_materialized_us','own_batch_ready_us'):
            with self.assertRaises(ValueError):
                self.request(cancelled_us=35_000_101, **{k:101})

    def test_progress_failure_is_still_a_failure_and_retains_evidence(self):
        reports = [dict(highest_round=4) for _ in range(31)]
        result = {}
        remote._require_raptr_progress(result, range(31), reports)
        self.assertEqual(result['raptr_progress']['below_round_four'], [])
        reports[17]['highest_round'] = 3
        with self.assertRaisesRegex(ValueError,'round four'):
            remote._require_raptr_progress(result, range(31), reports)
        self.assertEqual(result['raptr_progress']['below_round_four'], [17])
        self.assertEqual(result['raptr_progress']['highest_round']['17'], 3)


class Worker(unittest.TestCase):
    def test_phase_failures_prevent_receipt_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'node').write_text('fixture')
            worker.write(root/'request.json', dict(protocol='raptr', binary_sha256=worker.digest(root/'node'),
                                                    replica=2, artifact=tmp, evaluation_profile=worker.COMPACT))
            worker.write(root/'resource-summary.json',dict(status='completed',cleanup_confirmed=True))
            worker.write(root/'config.json',dict(latency_trace={'max_events': 100}))
            cases = [('native_receipt', 23, True), ('native_receipt', 0, False),
                     ('latency_trace', 0, True), ('local_summary', 0, True)]
            for stage, status, ok in cases:
                reply = subprocess.CompletedProcess(['node'], status, json.dumps(dict(verified=ok,signer=2)),
                                                     'sensitive-data')
                with self.subTest(stage=stage,status=status), patch.object(worker, 'root_for',return_value=root), \
                        patch.object(worker.subprocess,'run',return_value=reply), \
                        patch('raptr_latency_decomposition.analyze',return_value={'origin_stages':[{}]}) as trace, \
                        patch('replica_evidence.raptr_report',side_effect=ValueError('sensitive-data')) as local, \
                        patch.object(sys,'path',list(sys.path)):
                    if stage == 'latency_trace':
                        trace.side_effect = ValueError('sensitive-data')
                    try:
                        worker.rpc(dict(action='verify',nonce='fixture',local_summary=True))
                    except RuntimeError:
                        error = subprocess.CalledProcessError(1,['ssh'],stderr=traceback.format_exc())
                    else:
                        self.fail('verification error was not raised')
                    failure = remote._raptr_verification_failure(2,error)
                    self.assertEqual(failure['stage'], stage)
                    if status:
                        self.assertEqual(failure['native_exit'], status)
                    self.assertNotIn('sensitive', json.dumps(failure))
                    self.assertEqual(trace.called, stage != 'native_receipt')
                    self.assertEqual(local.called, stage == 'local_summary')
                    self.assertFalse((root/'verification.json').exists())

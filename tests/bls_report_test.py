"""Offline CSV semantics for verified CPU sweeps."""
import csv
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'benchmark'))
from bench.bls_report import export
from role_summary import aggregate, encode


def arm(n, **kw):
    return dict(dict(trial_id=f'cpu{n}', protocol='raptr', nodes=2, rate=100,
                     status='completed', scheduled=1000, admitted=800, unadmitted=200,
                     completed=750, admitted_unfinished=50, completion_fraction=.75,
                     admission_p95_status='censored', admission_p95_lower_bound_ms=123,
                     duration_s=10, goodput_tps=70, trial_vcpus=n, cpu_topology_sha256='a'*64), **kw)


def capture(protocol='raptr', labels=('availability_generate',)):
    reports = [dict(replica=i, role_timing={op: encode([1_000_000]*(1+i)) for op in labels})
               for i in range(2)]
    if protocol == 'autobahn':
        reports[0]['role_timing_window_us'] = dict(observed=990000, deadline=1000000)
        reports[1] = dict(replica=1, role_timing_unavailable='stale_snapshot')
    return dict(role_timing=aggregate(protocol, reports))


class BlsReport(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name)/'logs'

    def read(self, rows, stages):
        reports = export(rows, stages, self.out)
        def csv_rows(name):
            with open(reports[name], newline='') as f:
                return list(csv.DictReader(f))
        return csv_rows('bls_operations_csv'), csv_rows('bls_pairs_csv')

    def test_matched_reverse_order_keeps_cohort_and_nested_work_separate(self):
        stage = capture(labels=('availability_generate', 'qs_ack_deferred', 'qs_dispatch_queue',
                                'consensus_bls_sign', 'qs_bls_verify_share',
                                'qs_bls_verify_share_rejected', 'qs_proof_envelope'))
        spans, [pair] = self.read([arm(8, goodput_tps=77, admitted=810), arm(4)],
                                  {'cpu4': capture(), 'cpu8': stage})
        self.assertEqual(pair['admitted_delta_8_minus_4'], '10')
        self.assertEqual(pair['goodput_ratio_8_over_4'], '1.1')
        self.assertEqual(pair['completion_fraction_4'], '0.75')
        self.assertEqual(pair['admission_p95_lower_bound_ms_4'], '123')
        self.assertEqual(pair['admission_p95_ms_4'], '')
        data = {r['operation']: r for r in spans if r['trial_vcpus'] == '8'}
        self.assertEqual(data['qs_ack_deferred']['kind'], 'deferred')
        self.assertEqual(data['qs_dispatch_queue']['kind'], 'queue')
        self.assertEqual(data['qs_proof_envelope']['kind'], 'inclusive_path')
        self.assertEqual(data['qs_bls_verify_share_rejected']['outcome'], 'rejected')
        self.assertEqual(data['qs_bls_verify_share']['outcome'], 'success')
        obs = data['availability_generate']
        self.assertEqual([obs[k] for k in ('observers','count','total_ns','mean_ms','p95_upper_ms')],
                         ['2','3','3000000','1.0','1.0'])
        missing = next(r for r in spans if r['operation']=='qs_ack_deferred' and r['trial_vcpus']=='4')
        self.assertEqual((missing['timing_status'], missing['count']), ('no_observations', ''))

    def test_stale_snapshot_and_absent_trial(self):
        spans, [pair] = self.read([arm(4, protocol='autobahn')], {'cpu4': capture('autobahn')})
        self.assertEqual(pair['cohort_comparison'], 'missing_arm')
        self.assertEqual(pair['goodput_delta_tps_8_minus_4'], '')
        self.assertEqual(spans[0]['stale_replicas'], '[1]')
        self.assertEqual(spans[0]['timing_status'], 'stale_snapshot')
        self.assertEqual(spans[0]['count'], '')

    def test_missing_failed_and_mismatched(self):
        for change, expected in (({'status':'failed'}, 'unverified_trial'),
                                 ({'signature_mode':'different'}, 'controls_differ'),
                                 ({'cpu_topology_sha256':'b'*64}, 'controls_differ'),
                                 ({'cpu_topology_sha256':None}, 'missing_cpu_evidence'),
                                 ({'admitted':None}, 'missing_cohort')):
            spans, [pair] = self.read([arm(4), arm(8, **change)], {'cpu8':capture()})
            self.assertEqual(pair['cohort_comparison'], expected)
            self.assertEqual(pair['goodput_ratio_8_over_4'], '')
            self.assertEqual(spans[0]['timing_status'], 'unavailable')
            if expected=='unverified_trial':
                self.assertEqual(pair['goodput_tps_8'], '')
                self.assertEqual(spans[-1]['timing_status'], 'trial_failed')

    def test_lane_labels_and_zero_denominator(self):
        stage = capture('simpleit-mempool', ('prepare_combine',))
        spans, [pair] = self.read([arm(4, protocol='simpleit-mempool', goodput_tps=0),
                                   arm(8, protocol='simpleit-mempool')], {'cpu4':stage,'cpu8':stage})
        self.assertEqual(spans[0]['operation_phase'], 'advancement')
        self.assertEqual(pair['goodput_ratio_8_over_4'], '')
        self.assertEqual(pair['goodput_delta_tps_8_minus_4'], '70')

    def test_ordinary_reports_unchanged_and_invalid_arms_fail(self):
        self.assertEqual(export([{'protocol':'raptr'}], {}, self.out), {})
        self.assertFalse(self.out.exists())
        for rows in ([arm(4),arm(4)], [arm(12)]):
            with self.assertRaisesRegex(ValueError,'CPU arm'):
                export(rows, {}, self.out)


if __name__ == '__main__':
    unittest.main()

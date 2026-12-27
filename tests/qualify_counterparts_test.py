"""Offline local gate tests with a verified-observer schema and no validators."""
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import qualify_counterparts as gate


class NativeWindow(unittest.TestCase):
    def test_only_identifiable_measurement_traffic_counts(self):
        from qualify_mysticeti_local import traffic_summary
        result = dict(status='completed', warmup_us=15_000_000, cohort=dict(
            scheduled=30, admitted=30, completed=30, window=dict(completion_count=25)))
        row = dict(nodes=4, warmup_s=15, duration_s=30, protocol='autobahn')
        processes = [dict(observed_us=45_000_001, window_written_bytes=15, written_bytes=40) for _ in range(8)]
        result['traffic_ledger'] = dict(per_process=processes, includes='primary and worker only',
            measurement_written_bytes=120, whole_run_written_bytes=320)
        data = gate.local_metrics(result, row)
        self.assertEqual(data['traffic_measurement_written_bytes'], 120)
        self.assertEqual(data['traffic_mbps_per_replica'], 8e-6)
        self.assertIn('per-operation', data['traffic_window_quality'])
        processes[0]['observed_us'] -= 2
        self.assertIsNone(gate.local_metrics(result, row)['traffic_measurement_written_bytes'])
        del result['traffic_ledger']
        row.update(protocol='mysticeti-c')
        result['traffic'] = traffic_summary({k:[dict(request_ns=v, written_bytes=v)]*4
            for k,v in zip(('before_load', 'before_measure', 'after_measure', 'final'), (2, 7, 19, 35))})
        data = gate.local_metrics(result, row)
        self.assertEqual(data['traffic_measurement_written_bytes'], 48)
        self.assertEqual(data['traffic_load_written_bytes'], 68)
        self.assertEqual(data['traffic_sampled_total_written_bytes'], 140)
        self.assertIn('sampled', data['traffic_window_quality'])
        result['traffic']['measurement_written_bytes'] += 1
        with self.assertRaisesRegex(ValueError, 'counters disagree'):
            gate.local_metrics(result, row)


    def test_measurement_goodput_excludes_warmup_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with closing(sqlite3.connect(root/'cohort-reduction.sqlite')) as db:
                db.execute('CREATE TABLE windows(replica INTEGER, start INTEGER, end INTEGER, observed INTEGER, correct INTEGER)')
                db.execute('CREATE TABLE requests(origin INTEGER, scheduled INTEGER, admitted INTEGER, done INTEGER, rejected INTEGER)')
                origins = []
                for i in range(4):
                    db.execute('INSERT INTO windows VALUES(?,15000000,45000000,50000000,1)', (i,))
                    db.executemany('INSERT INTO requests VALUES(?,?,?,?,NULL)', [
                        (i, 14000000, 14000000, 16000000), (i, 44000000, 44000000, 45000001)])
                    origins.append(dict(origin=i, scheduled=1, admitted=1, completed=1,
                                        window_completion_count=1, window_u_out_bytes=25))
                db.commit()
            cohort = dict(scheduled=4, admitted=4, completed=4, origins=origins, window=dict(completion_count=4))
            result = gate.autobahn_window(dict(reduction=dict(cohort=cohort)), root,
                                          dict(warmup=15, duration=30, useful_bytes=25))
            self.assertEqual(result['warmup_us'], 15_000_000)
            self.assertEqual(cohort['window']['completion_count'], 0)
            self.assertEqual(cohort['warmup']['outputs_during_measurement'], 4)
            self.assertTrue(all(not row['outputs'] for row in result['output_gaps']))
            self.assertFalse(gate.engine.accepted(dict(status='completed', duration_s=30, rate=10000,
                metrics=dict(admission_fraction=1, completion_fraction=1, measurement_completion_count=0,
                             goodput_tps=1, stability=cohort['window']['stability']))))


if __name__ == '__main__':
    unittest.main()

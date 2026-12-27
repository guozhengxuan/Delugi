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

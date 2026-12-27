"""Receipt-bound Raptr ingest diagnostics, independent of latency coverage."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import raptr_latency_decomposition_test as fixtures
from stage_summary import merge


class RaptrIngestDiagnostics(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.fixture = fixtures.RaptrDecomposition()
        self.fixture.setUp()
        self.path, self.node, self.auth = self.fixture.fixture(temp.name)
        self.receipt = self.node/'final.json'
        self.old = dict(checked_batches=8, skipped_batches=2, failed_checks=1, evicted_batches=3,
                        hit_batches=4, hit_transactions=600, miss_batches=2, miss_transactions=120,
                        cached_payload_bytes=42000, cached_transactions=100)
        self.new = dict(self.old, early_hit_batches=3, early_hit_transactions=500,
                        late_hit_batches=1, late_hit_transactions=100)

    def analyze(self):
        return self.fixture.analyze_fixture(self.path, self.node, self.auth)

    def counters(self, value):
        receipt = json.loads(self.receipt.read_text())
        receipt['body']['ingest_verification'] = value
        self.receipt.write_text(json.dumps(receipt))

    def test_counter_source_and_trace_binding(self):
        original = self.analyze()
        self.assertNotIn('ingest_verification', original['origin_stages'][0])
        self.assertNotIn('ingest_operations', original['origin_stages'][0])
        self.counters(dict(self.new, unknown_counter={'unbounded': []}))
        with self.assertRaisesRegex(ValueError, 'receipt-bound source changed'):
            self.analyze()
        self.fixture.refresh(self.node, self.auth)
        op = dict(count=8, sum_ns=13000, max_ns=2300)
        trace_path = self.node/'latency-trace.json'
        trace = json.loads(trace_path.read_text())
        trace['adapter_profile'] = {'measurements': {
            'ingest': {'parallel_batch': dict(op, log2_us=[1]*32), 'queue': op, 'other': {}},
            'publication': {'parallel_batch': dict(count=2, sum_ns=500, max_ns=450)}}}
        trace['ingest_verification'] = {'hit_batches': 999}
        trace_path.write_bytes(fixtures.spooled(trace))
        with self.assertRaisesRegex(ValueError, 'receipt-bound source changed'):
            self.analyze()
        self.fixture.refresh(self.node, self.auth)
        after = self.analyze()
        report = after['origin_stages'][0]
        self.assertEqual(report['ingest_verification'], self.new)
        self.assertEqual(report['ingest_operations'], {'parallel_batch': op, 'queue': op})
        self.assertEqual(report['publication_operations']['parallel_batch']['count'], 2)
        for field in ('covered', 'stages', 'common_stages', 'excluded'):
            self.assertEqual(after[field], original[field])
        self.assertEqual(merge([report], 'raptr', after['run_id'], [0], expected=after),
                         merge(original['origin_stages'], 'raptr', original['run_id'], [0], expected=original))

    def test_disabled_and_historical_receipts(self):
        before = self.analyze()['origin_stages']
        self.counters(None)
        self.fixture.refresh(self.node, self.auth)
        self.assertEqual(self.analyze()['origin_stages'], before)
        self.counters(self.old)
        self.fixture.refresh(self.node, self.auth)
        self.assertEqual(self.analyze()['origin_stages'][0]['ingest_verification'], self.old)

    def test_malformed_counters_rejected_even_after_rebinding(self):
        partial = self.new.copy()
        del partial['late_hit_batches']
        for value in ([], False, {'checked_batches': True}, {'evicted_batches': -1},
                      {'cached_transactions': 2**64}, {'miss_batches': 3.25}, partial,
                      dict(self.new, late_hit_batches=2), dict(self.new, early_hit_transactions=400)):
            with self.subTest(value=value):
                self.counters(value)
                self.fixture.refresh(self.node, self.auth)
                with self.assertRaises(ValueError):
                    self.analyze()


if __name__ == '__main__':
    unittest.main()

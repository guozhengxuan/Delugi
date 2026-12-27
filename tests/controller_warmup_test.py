"""Warmup selection happens only after complete signed observer replay."""
from pathlib import Path
import json
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
from cohort_metrics_test import fixture
from cohort_store import CohortDatabase
import common_sustained_remote as remote
import raptr_latency_decomposition_test as raptr
import run_sustained as runner


class ControllerWarmup(unittest.TestCase):
    def test_delugi_carry_in_is_checked_but_not_counted(self):
        ledgers = fixture()
        ledgers[0]['requests'].append(dict(ledgers[0]['requests'][0], sequence=1, request_id='b',
            scheduled_us=4_000, admitted_us=4_100, batch_ready_us=4_200, materialized_us=5_000))
        for ledger in ledgers.values():
            ledger.update(window_start_us=4_000, window_end_us=1_004_000, observed_us=1_005_000)
            ledger['outputs'].append(dict(ledger['outputs'][0], request_id='b', output_index=2))
        with tempfile.TemporaryDirectory() as tmp:
            db = CohortDatabase(Path(tmp)/'cohort.sqlite', ledgers)
            try:
                db.ingest(lambda i,k: iter(ledgers[i][k]))
                cohort = db.summarize()
                self.assertEqual(cohort['window']['completion_count'], 2)
                runner._matched_window(db, cohort, 1_000_000, 4_000, 100)
                self.assertEqual(cohort['warmup']['outputs_during_measurement'], 1)
                self.assertEqual(cohort['window']['completion_count'], 1)
                self.assertEqual(cohort['window']['u_out_bytes'], 100)
                self.assertEqual(cohort['window']['pending_at_end'], 0)
            finally:
                db.close()

    def test_raptr_excluded_warmup_is_still_joined_against_output(self):
        f = raptr.RaptrDecomposition()
        f.setUp()
        with tempfile.TemporaryDirectory() as directory:
            path, node, auth = f.fixture(directory)
            requests = node/'requests.jsonl'
            rows = [json.loads(line) for line in requests.read_text().splitlines()]
            for row in rows[1:]:
                row.update(planned_us=101, admitted_us=102)
            def run():
                requests.write_text(''.join(json.dumps(r)+'\n' for r in rows))
                f.refresh(node, auth)
                return raptr.d.analyze(path, node.parent, [0], authentication=auth, warmup_us=1)
            result = run()
            self.assertEqual((result['scheduled'], result['completed']), (2,1))
            self.assertEqual(result['origin_stages'][0]['scheduled'], 2)
            self.assertEqual(result['covered'], 0)
            rows[0]['first_materialized_us'] += 1
            with self.assertRaisesRegex(ValueError, 'endpoints disagree'):
                run()

    def test_raptr_rejects_bad_window_and_unsupported_spool(self):
        f = raptr.RaptrDecomposition()
        f.setUp()
        with tempfile.TemporaryDirectory() as directory:
            path, node, auth = f.fixture(directory)
            for bad in (-1, True, 1_000, 1_001):
                with self.assertRaisesRegex(ValueError, 'warmup'):
                    raptr.d.analyze(path, node.parent, [0], authentication=auth, warmup_us=bad)
            trace = node/'latency-trace.json'
            trace.write_text(json.dumps(dict(json.loads(trace.read_text()), spool={})))
            f.refresh(node, auth)
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                f.analyze_fixture(path, node, auth)

    def test_raptr_round_shortfall_and_exact_rpc_window(self):
        result = {}
        sent = []
        def rpc(host, action, **kw):
            sent.append((action,kw))
            return dict()
        remote._verify_raptr_hosts([{'replica':0}],rpc,result,local_summary=True,warmup_us=15_000_000)
        self.assertEqual(sent,[('verify',dict(local_summary=True,warmup_us=15_000_000))])
        with self.assertRaisesRegex(ValueError, 'round four'):
            remote._require_raptr_progress(result,[0,1],[dict(highest_round=3),dict(highest_round=4)])
        self.assertEqual(result['failure_kind'],'raptr_round_shortfall')
        self.assertEqual(result['raptr_progress']['below_round_four'],[0])

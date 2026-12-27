"""Synthetic Delugi trace replay with no validator, socket or cloud dependencies."""
from collections import Counter
from pathlib import Path
import sqlite3
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from cohort_metrics import identity
import delugi_trace
from delugi_trace_index import TraceIndex
from latency_decomposition import request_stages
from role_summary import encode


def event(name, at, r=4, **detail):
    return dict(event=name, at_us=at, round=r, detail=detail)


CONTEXT = event('run_context', 0, 0, instance=[1] * 32)


def trace(events, **changes):
    return dict(dict(schema=delugi_trace.CURRENT, replica=1, dropped=0, events=events), **changes)


class TraceIndexTest(unittest.TestCase):
    def test_one_pass_stable_boundaries_digest_and_producer(self):
        digest, batch = [9] * 32, [2] * 32
        events = [
            CONTEXT,
            event('batch_materialized', 21, 5, exact_batch_id=batch, producer=1),
            event('batch_materialized', 19, exact_batch_id=batch, producer=1),
            event('batch_materialized', 19, 6, exact_batch_id=batch, producer=0),
            event('prefix_release', 16, digest='wrong'),
            event('prefix_release', 14, digest=digest),
            event('prefix_release', 14, digest='wrong'),
            event('payload_ready', 15, producer=0),
            event('payload_ready', 18, producer=1),
            event('proposal_validated', 4, digest='wrong'),
            event('proposal_validated', 6, digest=digest),
            event('proposal_validated', 5, digest=identity(digest)),
            event('classified', 7, status='Skip'),
            event('classified', 8, status={'Commit': 'wrong'}),
            event('classified', 10, status={'Commit': digest}),
            event('batch_sealed', 4, 0, exact_batch_id=batch),
            event('batch_sealed', 3, 0, exact_batch_id=identity(batch)),
        ]
        source = trace(iter(events), total=len(events), max_events=2,
                       counts=dict(Counter(e['event'] for e in events)))
        with TraceIndex(source, 0) as index:
            self.assertEqual(index.context, CONTEXT)
            queries = []
            index.db.set_trace_callback(queries.append)
            key = identity(batch)
            for _ in range(128):
                self.assertIn(key, index.sealed)
                self.assertIn(key, index.materialized)
                self.assertEqual(request_stages(dict(admitted_us=1), dict(materialized_us=20),
                                                index.sealed[key], index.materialized[key], index.rounds),
                                 [2, 2, 5, 4, 4, 2])
            self.assertLessEqual(len(queries), 4)
            self.assertNotIn('unknown', index.materialized)
            self.assertEqual(index.rounds.get(99, []), [])
        with self.assertRaises(sqlite3.ProgrammingError):
            index.db.execute('SELECT 1')

    def test_recovery_without_proposal_and_legacy_descriptor_barrier(self):
        events = [CONTEXT, event('prefix_release', 6, digest='d'),
                  event('classified', 5, status={'Commit': 'd'}),
                  event('descriptor_accepted', 4, digest='d'),
                  event('proposal_validated', 2, digest='fork'),
                  event('payload_ready', 7)]
        args = (dict(admitted_us=1), dict(materialized_us=9), event('batch_sealed', 2),
                event('batch_materialized', 8, producer=1))
        with TraceIndex(trace(events), 0) as index:
            with self.assertRaisesRegex(ValueError, 'recovered_descriptor_without_local_proposal'):
                request_stages(*args, index.rounds)
        events.append(event('proposal_validated', 3, digest='d'))
        with TraceIndex(trace(events, schema=delugi_trace.LEGACY), 0) as index:
            self.assertEqual(request_stages(*args, index.rounds), [1, 1, 2, 1, 1, 2])

    def test_streaming_histograms_and_exhaustion(self):
        def rows():
            yield CONTEXT
            yield dict(event('proposal_verify', 13, path='ingest'), start_us=9)
            yield dict(event('input_membership', 14), start_us=10)
            yield dict(event('input_construct', 14), start_us=10)
            yield dict(event('proposal_verify', 23, path='assembled'), start_us=20)
            for i in range(20_000):
                yield dict(event('proposal_verify', 10 + i % 4, path='ingest'), start_us=10)
            yield event('batch_sealed', 28, exact_batch_id='last')
            terminal.append(True)

        terminal = []
        with TraceIndex(trace(rows(), detail_stride=64, detail_width=8), 10) as index:
            self.assertEqual(terminal, [True])
            self.assertIn('last', index.sealed)
            self.assertEqual(index.spans, dict(role_sampling=dict(detail_stride=64, detail_width=8),
                role_timing=dict(availability_generate=encode([4000]), proposal_verify_self=encode([3000]),
                                 proposal_verify=encode([0, 1000, 2000, 3000] * 5000))))

    def test_incomplete_or_misbound_events_fail_before_lookup(self):
        for source in (trace([]), trace([CONTEXT, CONTEXT]), trace([CONTEXT], dropped=1),
                       trace([CONTEXT], dropped=False), trace([CONTEXT], run_error='bad'),
                       trace([CONTEXT], total=2), trace([CONTEXT], counts={'run_context': 2}),
                       trace([CONTEXT], counts={'other': 1}), trace([CONTEXT], max_events=0),
                       trace([CONTEXT, event('dispatch', 3)], total=1),
                       trace([event('run_context', 1, instance=[1])]),
                       trace([CONTEXT, dict(event('proposal_verify', 3, path='ingest'), start_us=4)])):
            with self.subTest(source=source), self.assertRaises(ValueError):
                with TraceIndex(source, 0):
                    self.fail('invalid trace admitted')

    def test_terminal_verification_failure_closes_temporary_database(self):
        def broken_stream():
            yield CONTEXT
            yield event('batch_sealed', 10, exact_batch_id='b')
            raise ValueError('wrong frozen digest')

        index = TraceIndex(trace(broken_stream()), 0)
        with self.assertRaisesRegex(ValueError, 'wrong frozen digest'):
            with index:
                self.fail('unverified stream admitted')
        with self.assertRaises(sqlite3.ProgrammingError):
            index.db.execute('SELECT 1')


if __name__ == '__main__':
    unittest.main()

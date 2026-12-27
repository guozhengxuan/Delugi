"""One-pass reduction of a frozen Delugi trace for origin-local stage accounting."""
from collections import Counter
from functools import lru_cache
import json
import sqlite3

from cohort_metrics import identity
import delugi_trace
from role_summary import delugi_spans


_BATCH = {'batch_sealed', 'batch_materialized'}
_ROUND = {'prefix_release', 'proposal_validated', 'descriptor_accepted', 'classified', 'payload_ready'}

# Equivalent to stable sorting by at_us followed by setdefault. Keep the original
# ordinal for ties between distinct boundaries (including v1 and v2 payloads).
_INSERT = """
    INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(bucket, kind, selector) DO UPDATE SET
        stamp=excluded.stamp, ordinal=excluded.ordinal, body=excluded.body
    WHERE excluded.stamp < evidence.stamp
"""


def _uint(value):
    return type(value) is int and 0 <= value < 2**64


def _boundary(event):
    """Keep distinct forks until the earliest prefix release fixes the digest."""
    kind, detail = event['event'], event['detail']
    if kind in _BATCH:
        return 'b' + identity(detail['exact_batch_id']), ''
    bucket = 'r' + str(event['round'])
    if kind == 'payload_ready':
        if 'producer' not in detail:  # Legacy descriptor-wide barrier.
            return bucket, ''
        producer = detail['producer']
        if not _uint(producer) or producer >= 50:  # Largest supported process committee.
            raise ValueError('invalid Delugi payload producer')
        return bucket, str(producer)
    if kind == 'classified':
        status = detail['status']
        if not isinstance(status, dict) or 'Commit' not in status:
            return None
        return bucket, identity(status['Commit'])
    digest = identity(detail['digest'])
    return bucket, '' if kind == 'prefix_release' else digest


class _Lookup:
    """Requests from the same batch share a lookup, including absent evidence."""
    def __init__(self, query):
        self._find = lru_cache(maxsize=128)(query)

    def __contains__(self, key):
        return self._find(key) is not None

    def __getitem__(self, key):
        value = self._find(key)
        if value is None:
            raise KeyError(key)
        return value

    def get(self, key, default=None):
        value = self._find(key)
        return default if value is None else value


def _batch(db, kind, key):
    row = db.execute('SELECT body FROM evidence WHERE bucket=? AND kind=?', ('b' + key, kind)).fetchone()
    return json.loads(row[0]) if row else None


def _round(db, number):
    bucket = 'r' + str(number)
    release = db.execute("SELECT body FROM evidence WHERE bucket=? AND kind='prefix_release'",
                         (bucket,)).fetchone()
    if not release:
        return None
    digest = identity(json.loads(release[0])['detail']['digest'])
    # At most one row per producer and one per relevant digest-bound event,
    # even when unrelated forks or repeated observations fill the input.
    rows = db.execute("""SELECT body FROM evidence
                         WHERE bucket=? AND (kind IN ('prefix_release','payload_ready') OR selector=?)
                         ORDER BY stamp, ordinal""", (bucket, digest))
    return [json.loads(body) for body, in rows]


class TraceIndex:
    """Index just the evidence used by latency_decomposition.request_stages."""
    def __init__(self, trace, start, *, allow_unbound_legacy=False):
        self.trace, self.start = trace, start
        self.allow_unbound_legacy = allow_unbound_legacy and trace.get('schema') == delugi_trace.LEGACY
        self.context = None

    def __enter__(self):
        trace = self.trace
        if (trace.get('schema') not in (delugi_trace.CURRENT, delugi_trace.LEGACY)
                or not _uint(trace.get('replica')) or not _uint(trace.get('dropped'))
                or trace['dropped'] or trace.get('run_error') is not None):
            raise ValueError('incomplete or mismatched Delugi trace')
        # An empty SQLite filename creates a private temporary database which
        # spills to disk and is removed on close, including on replay failure.
        db = self.db = sqlite3.connect('')
        try:
            db.executescript("""
                PRAGMA temp_store=FILE;
                PRAGMA cache_size=-4096;
                PRAGMA mmap_size=0;
                CREATE TABLE evidence(
                    bucket TEXT, kind TEXT, selector TEXT, stamp BLOB, ordinal INTEGER, body TEXT,
                    PRIMARY KEY(bucket, kind, selector)
                ) WITHOUT ROWID;
            """)
            self.spans = delugi_spans(dict(trace, events=self._index()), self.start)
            db.commit()
            self.sealed = _Lookup(lambda key: _batch(db, 'batch_sealed', key))
            self.materialized = _Lookup(lambda key: _batch(db, 'batch_materialized', key))
            self.rounds = _Lookup(lambda number: _round(db, number))
            return self
        except BaseException:
            db.close()
            raise

    def __exit__(self, *exc):
        self.db.close()

    def _index(self):
        trace = self.trace
        total = trace.get('total')
        # Streaming recorders can spill past the in-memory retention setting.
        # The frozen total and event counts describe the complete population.
        cap = trace.get('max_events')
        counts = trace.get('counts')
        if (('total' in trace and not _uint(total))
                or ('max_events' in trace and (not _uint(cap) or not cap))
                or ('counts' in trace and (not isinstance(counts, dict)
                    or any(not _uint(n) or not n for n in counts.values())))):
            raise ValueError('invalid Delugi trace metadata')
        seen = Counter()
        n = 0
        for n, event in enumerate(trace['events'], 1):
            if ((total is not None and n > total)
                    or not isinstance(event, dict) or not isinstance(event.get('event'), str)
                    or not _uint(event.get('at_us')) or not _uint(event.get('round'))):
                raise ValueError('invalid or excess Delugi trace event')
            kind = event['event']
            if counts is not None:
                seen[kind] += 1
                if seen[kind] > counts.get(kind, 0):
                    raise ValueError('Delugi trace counts differ')
            if kind == 'run_context':
                if self.context is not None:
                    raise ValueError('duplicate Delugi run context')
                identity(event['detail']['instance'])
                self.context = event
            elif kind in _BATCH or kind in _ROUND:
                boundary = _boundary(event)
                if boundary is not None:
                    bucket, selector = boundary
                    # Big-endian bytes retain the full unsigned Rust clock range.
                    self.db.execute(_INSERT, (bucket, kind, selector, event['at_us'].to_bytes(8, 'big'),
                                              n, json.dumps(event, separators=(',', ':'))))
            elif kind in ('input_construct', 'proposal_verify'):
                yield event
        if self.context is None and not self.allow_unbound_legacy:
            raise ValueError('missing Delugi run context')
        if (total is not None and n != total) or (counts is not None and seen != counts):
            raise ValueError('incomplete Delugi trace population')

"""Read receipt-bound Raptr timing evidence with a bounded working set."""
from contextlib import contextmanager
from functools import lru_cache
import hashlib
import json
import os
import sqlite3
import stat

import run_raptr_shared_local as native


FILE_LIMIT = 12 * 1024**3
LINE_LIMIT = 64 * 1024**2
_HEADER_END = b',"events":[\n'


def _unique(items):
    value = dict(items)
    if len(value) != len(items):
        raise ValueError('duplicate latency trace field')
    return value


@contextmanager
def read(path, config, config_hash, replica, descriptor, *, legacy_limit=None):
    """Authenticate exact bytes while reading the single JSON document.

    The original bounded archive has one line and a hard event cap. New
    archives declare an exact population and frame one event per line.
    """
    limit = config['latency_trace']['max_events']
    if (type(limit) is not int or limit <= 0 or type(descriptor.get('rows', 1)) is not int
            or descriptor.get('rows', 1) != 1):
        raise ValueError('invalid latency trace descriptor or configuration')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as source:
        info = os.fstat(source.fileno())
        size = info.st_size
        if (not stat.S_ISREG(info.st_mode) or size > FILE_LIMIT
                or ('bytes' in descriptor and descriptor['bytes'] != size)):
            raise ValueError('invalid latency trace file or length')
        digest = hashlib.sha256()

        def line():
            row = source.readline(LINE_LIMIT + 1)
            digest.update(row)
            if source.tell() > size:
                raise ValueError('latency trace grew during replay')
            return row

        def records(count):
            for i in range(count):
                row = line()
                suffix = b',\n' if i + 1 < count else b'\n'
                if len(row) > LINE_LIMIT or not row.endswith(suffix):
                    raise ValueError('oversized or truncated latency trace event')
                event = json.loads(row[:-len(suffix)], object_pairs_hook=_unique)
                if not isinstance(event, dict) or not isinstance(event.get('event'), str):
                    raise ValueError('latency trace event must be an object')
                native.uint(event.get('at_us'), 'latency event time')
                yield event
            if line() != b']}\n':
                raise ValueError('unexpected latency trace length or trailer')

        head = line()
        if head.endswith(_HEADER_END):
            if len(head) > LINE_LIMIT:
                raise ValueError('oversized latency trace header')
            trace = json.loads(head[:-len(_HEADER_END)] + b'}', object_pairs_hook=_unique)
            if 'events' in trace:
                raise ValueError('duplicate latency trace events')
            count = native.uint(trace.get('event_count'), 'event count', size)
            if 'spool' in trace:
                spool = trace['spool']
                if not isinstance(spool, dict):
                    raise ValueError('invalid latency trace spool')
                for field in ('backpressure_count', 'backpressure_us', 'bytes'):
                    native.uint(spool.get(field), field)
                if spool['bytes'] != size - len(head) - (4 if count else 3):
                    raise ValueError('latency trace spool byte count mismatch')
            trace['events'] = records(count)
        else:
            # Preserve the old limits for pre-spool files, even if a writer
            # adds an unframed event_count to try to bypass the original cap.
            maximum = legacy_limit if legacy_limit is not None else min(1024**3, limit*1024+4096)
            if size > maximum:
                raise ValueError('oversized legacy latency trace')
            tail = source.read(size - len(head) + 1)
            digest.update(tail)
            trace = json.loads(head + tail, object_pairs_hook=_unique)
            if (not isinstance(trace, dict) or 'event_count' in trace or not isinstance(trace.get('events'), list)
                    or len(trace['events']) > limit):
                raise ValueError('incomplete or oversized latency trace')
            trace['events'] = iter(trace['events'])
        if (trace.get('schema') != 'raptr-latency-trace-v1'
                or type(trace.get('replica')) is not int or trace['replica'] != replica
                or trace.get('run_id') != config['run_id'] or trace.get('configuration_sha256') != config_hash
                or trace.get('clock') != 'CLOCK_MONOTONIC'
                or type(trace.get('max_events')) is not int or trace['max_events'] != limit):
            raise ValueError('trace and request cohort belong to different runs or clocks')
        if type(trace.get('dropped')) is not int or trace['dropped'] != 0:
            raise ValueError('incomplete or mismatched latency trace')
        yield trace
        if (next(trace['events'], _END) is not _END or source.tell() != size
                or source.read(1) or digest.hexdigest() != descriptor['sha256']):
            raise ValueError('receipt-bound latency source changed or was only partially read')


_END = object()


@contextmanager
def storage():
    """Private temporary DB. SQLite removes the file on normal and exceptional close."""
    db = sqlite3.connect('')
    try:
        db.executescript("""
            PRAGMA temp_store=FILE;
            PRAGMA cache_size=-4096;
            PRAGMA mmap_size=0;
            CREATE TABLE boundary(kind INTEGER, key TEXT, stamp BLOB,
                                  PRIMARY KEY(kind, key)) WITHOUT ROWID;
            CREATE TABLE batch(id INTEGER PRIMARY KEY, metadata TEXT NOT NULL);
            CREATE TABLE credit(tx TEXT PRIMARY KEY, batch INTEGER NOT NULL, sequence TEXT) WITHOUT ROWID;
        """)
        yield db
    finally:
        db.close()


class Boundary:
    """Preserve the earliest local timestamp for each exact key, including unsigned u64."""
    def __init__(self, db, kind):
        self.db, self.kind = db, kind
        self.get = lru_cache(maxsize=256)(self._get)

    def record(self, key, stamp):
        self.db.execute("""INSERT INTO boundary VALUES (?, ?, ?)
                           ON CONFLICT(kind,key) DO UPDATE SET stamp=min(stamp,excluded.stamp)""",
                        (self.kind, json.dumps(key), stamp.to_bytes(8, 'big')))

    def _get(self, key):
        row = self.db.execute('SELECT stamp FROM boundary WHERE kind=? AND key=?',
                              (self.kind, json.dumps(key))).fetchone()
        return int.from_bytes(row[0], 'big') if row else None

    def __getitem__(self, key):
        value = self.get(key)
        if value is None:
            raise KeyError(key)
        return value


class Credits:
    """Store only own credits, sharing one copy of the timing metadata per batch."""
    def __init__(self, db, outputs, origin):
        self.db = db
        self.batch = lru_cache(maxsize=64)(self._batch)
        for output in outputs:
            for batch in output.pop('batches'):
                index = None
                for tx in batch.pop('transactions'):
                    if not tx['own_credit']:
                        continue
                    if (type(tx['origin']) is not int or tx['origin'] != origin
                            or tx['own_credit'] is not True or tx['eligible'] is not True
                            or tx['first_seen'] is not True):
                        raise ValueError('invalid or duplicate credited output')
                    request = native.hex_hash(tx['request_id'], 'credited request')
                    if index is None:
                        index = db.execute('INSERT INTO batch(metadata) VALUES (?)',
                                           (json.dumps([output, {'key': batch['key']}]),)).lastrowid
                    try:
                        db.execute('INSERT INTO credit VALUES (?, ?, ?)',
                                   (request, index, json.dumps(tx.get('sequence'))))
                    except sqlite3.IntegrityError as error:
                        raise ValueError('invalid or duplicate credited output') from error
        db.commit()

    def _batch(self, index):
        row, = self.db.execute('SELECT metadata FROM batch WHERE id=?', (index,)).fetchone()
        return json.loads(row)

    def take(self, key):
        row = self.db.execute('SELECT batch, sequence FROM credit WHERE tx=?', (key,)).fetchone()
        if row is None:
            return None
        self.db.execute('DELETE FROM credit WHERE tx=?', (key,))
        return json.loads(row[1]), *self.batch(row[0])

    def __bool__(self):
        return self.db.execute('SELECT 1 FROM credit LIMIT 1').fetchone() is not None

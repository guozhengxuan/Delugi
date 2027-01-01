"""Trial-scoped, lossless transport of frozen replica evidence.

The guest advertises content hashes, never file paths to fetch. The controller
selects suppliers by ordinal in that inventory. Both passes use the original
exporter's allowlist. Only lengths and hashes are handled during deferred
capture. Replay builds a temporary disk-backed dictionary, restores original
files and leaves all protocol-specific verification to the usual callers.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, closing
import gzip
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import struct
import subprocess
import tempfile
import time
import zlib

import runtime_evidence as wire

FORMAT = 'shared-payloads-v1'
# Fixed-width advertisements bound the selection bitmap and inventory. Further
# pieces escape literally, so the cap never truncates a valid observation.
_MAX_REFS = 1_000_000
_MAX = wire.CHUNK_BYTES
_OFFER = struct.Struct('>32sI')
_COMPACT = 1 << 31
_END = struct.Struct('>8sQQ32s')
_MAGIC = b'DLGEVD01'
_PROFILES = {'delugi', 'raptr', 'commit-moonshot', 'autobahn', 'autobahn-blips',
             'simpleit-mempool', 'simpleit-dispersed', 'mysticeti-c'}


def enabled(connections):
    return all(getattr(c, 'payload_dedup', False) is True for c in connections)


def _profile(protocol):
    if protocol == 'mysticeti':
        protocol = 'mysticeti-c'
    if protocol not in _PROFILES:
        raise ValueError('unsupported shared payload protocol')
    return protocol


def _digest(b):
    return hashlib.sha256(b).digest()


def _check(ok, message):
    if not ok:
        raise ValueError(message)


def _number(value, maximum, minimum=0):
    _check(type(value) is int and minimum <= value <= maximum, 'invalid evidence length or count')
    return value


def _read(source):
    while chunk := source.read(_MAX):
        yield chunk


def _pieces(root, name, protocol, replica, source, size):
    import evidence_native
    if protocol == 'raptr' and name == f'replicas/node-{replica}/output.jsonl':
        import evidence_raptr
        planned = wire.beneath(root, f'replicas/node-{replica}/planned.jsonl')
        yield from evidence_raptr.parts(source, planned if planned.is_file() else None, replica)
    elif evidence_native.handles(protocol, name):
        yield from evidence_native.parts(protocol, name, source)
    elif name.startswith('publication/') or name.startswith('schedule.'):
        for b in _read(source):
            yield b, b'', None
    else:
        # Keep per-origin schedules, event clocks and signatures in their own
        # archive. Never transfer an unrecognized file from outside the allowlist.
        yield from _read(source)


def _restore(protocol, body, overlay):
    if not overlay:
        return body
    if protocol == 'raptr':
        import evidence_raptr as codec
    else:
        import evidence_native as codec
    return codec.restore(body, overlay)


def _bit(mask, index):
    return bool(mask[index // 8] & (1 << (index % 8)))


def _write(root, names, metadata, protocol, replica, writer, selection, max_files, max_payload_bytes):
    """Produce the same ordered offers twice. Bind the second pass to the first."""
    inventory = selection is None
    fingerprint = hashlib.sha256()
    offered = total = sent = 0
    _number(len(names), max_files)
    # Source plans must be available before any compact batch on replay.
    ordered = sorted(names, key=lambda n: (not n.endswith('/planned.jsonl'), n))
    for name in ordered:
        path = wire.beneath(root, name)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
            before = os.fstat(source.fileno())
            _check(stat.S_ISREG(before.st_mode), 'invalid evidence input')
            size = before.st_size
            total = _number(total + size, max_payload_bytes)
            if not inventory:
                writer.record(dict(file=name, size=size))
                original = hashlib.sha256()
                for chunk in _read(source):
                    original.update(chunk)
                source.seek(0)
            for piece in _pieces(root, name, protocol, replica, source, size):
                if isinstance(piece, bytes):
                    if piece and not inventory:
                        writer.record(dict(literal=_number(len(piece), _MAX, 1)))
                        writer.write(piece)
                    continue
                body, overlay, compact = piece
                length = _number(len(body), _MAX, 1)
                _number(len(overlay), _MAX)
                if offered == _MAX_REFS:
                    if not inventory:
                        raw = _restore(protocol, body, overlay)
                        writer.record(dict(literal=_number(len(raw), _MAX, 1)))
                        writer.write(raw)
                    continue
                key = _digest(body)
                record = _OFFER.pack(key, length | (_COMPACT if compact is not None else 0))
                fingerprint.update(record)
                if inventory:
                    writer.write(record)
                else:
                    _check(offered < selection['count'], 'changed evidence inventory')
                    supplying = _bit(selection['mask'], offered)
                    encoded = supplying and compact is not None
                    payload = (compact if encoded else body) if supplying else b''
                    sent += int(supplying)
                    writer.record(dict(ref=key.hex(), size=length, overlay=len(overlay),
                                       supplied=len(payload), compact=encoded))
                    writer.write(overlay)
                    writer.write(payload)
                offered += 1
            after = os.fstat(source.fileno())
            _check((before.st_size, before.st_mtime_ns, before.st_ino) ==
                   (after.st_size, after.st_mtime_ns, after.st_ino), 'frozen evidence changed')
            if not inventory:
                writer.record(dict(end_file=original.hexdigest()))
    if not inventory:
        _check(selection['count'] == offered and selection['digest'] == fingerprint.hexdigest(),
               'changed evidence inventory')
        writer.record(dict(files=len(names), total=total, references=offered, supplied=sent))
    return total


def send(request, root, names, output, metadata, protocol, replica, *,
         max_files=wire.MAX_FILES,
         max_payload_bytes=wire.MAX_PAYLOAD_BYTES):
    """Called only after the existing guest export has checked the trial and allowlist."""
    if 'payload_dedup' not in request:
        return False
    op = request['payload_dedup']
    protocol = _profile(protocol)
    _check(op['format'] == FORMAT and op['protocol'] == protocol and op['replica'] == replica,
           'wrong evidence transfer identity')
    phase = op['phase']
    _check(phase in ('inventory', 'fetch'), 'unknown evidence transfer phase')
    selection = None
    if phase == 'fetch':
        count = _number(op['count'], _MAX_REFS)
        mask = bytes.fromhex(op['mask'])
        _check(len(mask) == (count+7)//8 and (not count % 8 or not mask[-1] >> (count % 8)),
               'invalid supplier selection')
        selection = dict(count=count, mask=mask, digest=op['digest'])
    with gzip.GzipFile(fileobj=output, mode='wb', compresslevel=1, mtime=0) as stream:
        writer = wire.Writer(stream)
        writer.record(dict(format=FORMAT, protocol=protocol, replica=replica, phase=phase, metadata=metadata))
        total = _write(Path(root), list(names), metadata, protocol, replica, writer, selection, max_files, max_payload_bytes)
    end = _END.pack(_MAGIC, writer.bytes, total, writer.digest.digest())
    if output.write(end) != len(end):
        raise OSError('short shared payload receipt')
    return True


def _request(job, phase, path, protocol, i, **selection):
    conn, command, request, timeout = job
    op = dict(format=FORMAT, phase=phase, protocol=protocol, replica=i, **selection)
    started = time.monotonic_ns()
    with path.open('x+b') as out:
        conn.command(command, input=json.dumps(dict(request, payload_dedup=op)).encode(),
                     stdout=out, stderr=subprocess.PIPE, timeout=timeout)
        _check(out.seek(0, os.SEEK_END) > _END.size, 'missing shared payload receipt')
        size = out.seek(-_END.size, os.SEEK_END)
        magic, length, total, digest = _END.unpack(out.read(_END.size))
        _check(magic == _MAGIC and length > 0, 'invalid shared payload receipt')
        _number(total, wire.MAX_PAYLOAD_BYTES)
        out.truncate(size)
        os.fsync(out.fileno())
    return dict(format=FORMAT, protocol=protocol, replica=i, sha256=digest.hex(), bytes=length,
                original_bytes=total, archive_bytes=size, transfer_ns=time.monotonic_ns()-started)


@contextmanager
def _input(path, transfer, i, phase, metadata=None):
    _check(path.resolve() == path and path.is_file() and path.stat().st_size == transfer['archive_bytes'],
           'invalid captured evidence file')
    with gzip.open(path, 'rb') as stream:
        reader = wire.Reader(stream)
        h = reader.record()
        _check(h['format'] == transfer['format'] == FORMAT and h['protocol'] == transfer['protocol']
               and h['replica'] == transfer['replica'] == i and h['phase'] == phase
               and isinstance(h['metadata'], dict) and (metadata is None or h['metadata'] == metadata),
               'evidence ownership metadata differs')
        yield reader, h['metadata']
        _check(not stream.read(1) and reader.bytes == transfer['bytes']
               and reader.digest.hexdigest() == transfer['sha256'], 'captured stream digest mismatch')


def _choose(directory, inventories, db):
    """One supplier per distinct body. Prefer validated plan references, then spread load."""
    db.execute('CREATE TABLE source(key BLOB PRIMARY KEY, host INTEGER, ordinal INTEGER, rank INTEGER) WITHOUT ROWID')
    hints = {}
    hosts = sorted(inventories)
    for pos, i in enumerate(hosts):
        receipt = inventories[i]
        with _input(directory/str(i), receipt, i, 'inventory') as (reader, _):
            count, extra = divmod(receipt['bytes'] - reader.bytes, _OFFER.size)
            _check(not extra, 'malformed evidence inventory')
            _number(count, _MAX_REFS)
            digest = hashlib.sha256()
            def rows():
                for begin in range(0, count, 8192):
                    block = reader.exact(min(count-begin, 8192)*_OFFER.size)
                    digest.update(block)
                    for k, (key, size) in enumerate(_OFFER.iter_unpack(block), begin):
                        _number(size & ~_COMPACT, _MAX, 1)
                        rank = (key[0] - pos) % len(hosts)
                        yield key, i, k, rank if size & _COMPACT else rank + len(hosts)
            db.executemany('INSERT INTO source VALUES (?,?,?,?) ON CONFLICT(key) DO UPDATE SET '
                           'host=excluded.host, ordinal=excluded.ordinal, rank=excluded.rank '
                           'WHERE excluded.rank < source.rank', rows())
            hints[i] = dict(count=count, digest=digest.hexdigest(), mask=bytearray((count+7)//8))
    for i, k in db.execute('SELECT host, ordinal FROM source'):
        hints[i]['mask'][k//8] |= 1 << (k % 8)
    return hints


def collect(output, protocol, jobs):
    """Parallel inventory, then parallel fetch, without any benchmark analysis."""
    output = Path(output).resolve()
    protocol = _profile(protocol)
    _check(bool(jobs) and all(type(i) is int and i >= 0 for i in jobs), 'invalid transfer members')
    with tempfile.TemporaryDirectory(dir=output) as tmp, ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        directory = Path(tmp)
        def inventory(i):
            return i, _request(jobs[i], 'inventory', directory/str(i), protocol, i)
        offers = dict(pool.map(inventory, jobs))
        with closing(sqlite3.connect(directory/'selection.sqlite')) as db:
            hints = _choose(directory, offers, db)
        def fetch(i):
            hint = hints[i]
            mask = hint['mask']
            path = output/f'evidence-{i}.stream.gz'
            r = _request(jobs[i], 'fetch', path, protocol, i, **dict(hint, mask=mask.hex()))
            r.update(inventory_bytes=offers[i]['archive_bytes'], references=hint['count'],
                     supplied=sum(bin(b).count('1') for b in mask),
                     transfer_ns=r['transfer_ns']+offers[i]['transfer_ns'])
            return i, r
        return dict(pool.map(fetch, jobs))


class Archive:
    """One private object index per trial. Concurrent readers have independent cursors."""

    def __init__(self, output, transfers, tmp):
        self.output = Path(output).resolve()
        self.transfers = {int(i): v for i, v in transfers.items()}
        self.store = Path(tmp)/'objects.sqlite'
        _check(len(self.transfers) == len(transfers) and
               len({v['protocol'] for v in transfers.values()}) == 1, 'mixed evidence transfers')

    def prepare(self):
        with closing(sqlite3.connect(self.store)) as db:
            db.execute('PRAGMA journal_mode=OFF')
            db.execute('CREATE TABLE objects(key BLOB PRIMARY KEY, body BLOB) WITHOUT ROWID')
            for i in self.transfers:
                with tempfile.TemporaryDirectory(dir=self.store.parent) as tmp:
                    self._visit(i, Path(tmp), db, None, wire.MAX_FILES, wire.MAX_PAYLOAD_BYTES, True)
            db.commit()

    def extract(self, i, destination, metadata, *, max_files=wire.MAX_FILES,
                max_payload_bytes=wire.MAX_PAYLOAD_BYTES):
        with closing(sqlite3.connect(self.store.as_uri()+'?mode=ro&immutable=1', uri=True)) as db:
            return self._visit(i, Path(destination), db, metadata, max_files, max_payload_bytes, False)

    def _visit(self, i, root, db, metadata, max_files, max_bytes, index):
        import evidence_raptr
        receipt = self.transfers[i]
        protocol = _profile(receipt['protocol'])
        _number(receipt['original_bytes'], max_bytes)
        path = self.output/f'evidence-{i}.stream.gz'
        planned = f'replicas/node-{i}/planned.jsonl'
        total = count = refs = supplied = 0
        with _input(path, receipt, i, 'fetch', metadata) as (reader, header), ExitStack() as stack:
            plan = None
            while True:
                entry = reader.record()
                if 'files' in entry:
                    break
                name = entry['file']
                wire.relative(name)
                size = _number(entry['size'], max_bytes-total)
                total += size
                count = _number(count+1, max_files)
                # Only a supplier's original plan is needed in the indexing pass.
                keep = not index or (protocol == 'raptr' and name == planned)
                with ExitStack() as files:
                    if keep:
                        dst = wire.beneath(root, name, create=True)
                        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                        f = files.enter_context(os.fdopen(fd, 'wb'))
                        digest = hashlib.sha256()
                        remaining = size
                    while True:
                        part = reader.record()
                        if 'end_file' in part:
                            if keep:
                                _check(not remaining and digest.hexdigest() == part['end_file'],
                                       'restored evidence length or hash differs')
                            break
                        if 'literal' in part:
                            raw = reader.exact(_number(part['literal'], _MAX, 1))
                        else:
                            refs = _number(refs+1, _MAX_REFS)
                            key = bytes.fromhex(part['ref'])
                            length = _number(part['size'], _MAX, 1)
                            _check(len(key) == 32 and type(part['compact']) is bool and
                                   not (protocol == 'raptr' and name == planned), 'invalid payload reference')
                            overlay = reader.exact(_number(part['overlay'], _MAX))
                            obj = reader.exact(_number(part['supplied'], length))
                            _check(not part['compact'] or (protocol == 'raptr' and 0 < len(obj) < length),
                                   'invalid plan reference')
                            if obj:
                                supplied += 1
                            if index:
                                if obj:
                                    if part['compact']:
                                        if plan is None:
                                            plan = stack.enter_context(evidence_raptr.PlanExpander(
                                                wire.beneath(root, planned), i))
                                        obj = plan.expand(obj)
                                    _check(len(obj) == length and _digest(obj) == key,
                                           'supplied payload digest differs')
                                    try:
                                        db.execute('INSERT INTO objects VALUES (?,?)', (key, zlib.compress(obj, 1)))
                                    except sqlite3.IntegrityError as exc:
                                        raise ValueError('duplicate payload supplier') from exc
                                continue
                            row = db.execute('SELECT body FROM objects WHERE key=?', (key,)).fetchone()
                            _check(row is not None, 'missing payload supplier')
                            body = zlib.decompress(row[0])
                            _check(len(body) == length and _digest(body) == key, 'shared payload mismatch')
                            raw = _restore(protocol, body, overlay)
                        if keep:
                            remaining -= _number(len(raw), _MAX, 1)
                            _check(remaining >= 0, 'restored file too large')
                            f.write(raw)
                            digest.update(raw)
            _check(entry == dict(files=count, total=total, references=refs, supplied=supplied)
                   and total == receipt['original_bytes'] and refs == receipt['references']
                   and supplied == receipt['supplied'], 'evidence terminal counts differ')
        return dict(format=FORMAT, sha256=receipt['sha256'], bytes=receipt['bytes'], files=count,
                    payload_bytes=total, metadata=header, archive_bytes=receipt['archive_bytes'],
                    inventory_bytes=receipt['inventory_bytes'], references=refs, supplied=supplied)


@contextmanager
def replay(output, transfers):
    """Open only after capture. Legacy receipts keep the original unpack path."""
    shared = [v.get('format') == FORMAT for v in transfers.values()]
    if not any(shared):
        yield None
        return
    _check(all(shared), 'partial shared payload capture')
    with tempfile.TemporaryDirectory(dir=output, prefix='payload-replay-') as tmp:
        archive = Archive(output, transfers, tmp)
        archive.prepare()
        yield archive

"""Reversible byte partitions for frozen native evidence, independent of replay.

Only the caller's allowlisted files may be opened. Record boundaries guide
deduplication, never acceptance. Unknown encodings and truncated tails remain
part of the evidence for the original strict verifiers, byte for byte.
"""
import re
import struct

_PIECE = 2 * 1024**2
_LIMIT = 8 * 1024**2
_MAP = 0x10000000  # Mysticeti's 256 MiB WAL mapping
_SPLICE = struct.Struct('<II')
_VARIABLE = re.compile(rb'"(?:own_credit|first_seen|materialized_us|post_handler_published_us|origin_eligible|elapsed_us)":'
                       rb'(true|false|null|[0-9]{1,20})(?=[,}])')


def _object(raw):
    return raw, b'', None


def _separate(raw, private):
    """Remove the supplied byte spans, preserving their exact values and positions."""
    shared = bytearray()
    side = bytearray()
    pos = 0
    for start, end in private:
        if end == start:
            continue
        if len(shared) + len(raw) - pos + len(side) + _SPLICE.size > _LIMIT:
            return _object(raw)
        shared.extend(raw[pos:start])
        side.extend(_SPLICE.pack(start - pos, end - start))
        side.extend(raw[start:end])
        pos = end
    if not pos:
        return _object(raw)
    shared.extend(raw[pos:])
    if not shared:
        return raw
    return bytes(shared), bytes(side), None


def restore(normalized, overlay):
    """Apply bounded insertions without interpreting any field as a claim."""
    if not normalized or len(normalized) + len(overlay) > _LIMIT:
        raise ValueError('invalid native evidence overlay size')
    if not overlay:
        return normalized
    restored = bytearray()
    pos = off = 0
    while off < len(overlay):
        if off + _SPLICE.size > len(overlay):
            raise ValueError('truncated native evidence overlay')
        skip, length = _SPLICE.unpack_from(overlay, off)
        off += _SPLICE.size
        if not length or pos + skip > len(normalized) or off + length > len(overlay):
            raise ValueError('invalid native evidence overlay span')
        restored.extend(normalized[pos:pos + skip])
        restored.extend(overlay[off:off + length])
        pos += skip
        off += length
    restored.extend(normalized[pos:])
    return bytes(restored)


def _timed(raw):
    return _separate(raw, (m.span(1) for m in _VARIABLE.finditer(raw)))


def _jsonl(source):
    # Simple-IT's signed output observer stores one native header per line.
    while raw := source.readline(_PIECE):
        yield _timed(raw)


def _page(source):
    # cohort_store._encode_page: the observer's manifest, elapsed time, total
    # and page cursor surround the array. Keep both ends exactly as written.
    raw = source.read(_LIMIT)
    prefix, mark, tail = raw.partition(b'"entries":[')
    end = tail.find(b'}]')
    if mark and end >= 0:
        yield prefix + mark
        yield _timed(tail[:end + 1])
        yield tail[end + 1:]
    elif raw:
        yield _object(raw)
    yield from _blocks(source)


def _cohort(source):
    # A Mysticeti materialized row starts at a stable native output index.
    # Ingress, batch and stage events may be interleaved at different positions.
    # Keep those events in the overlay and align groups by output count.
    buf = bytearray()
    spans = []
    pos = 0
    while line := source.readline(_PIECE):
        split = line.find(b',"origin_eligible":')
        if line.startswith(b'{"event":"materialized",') and split > 0:
            spans.append((pos, len(buf)))
            pos = len(buf) + split
        buf.extend(line)
        if len(spans) == 512 or len(buf) >= _PIECE:
            yield _separate(bytes(buf), [*spans, (pos, len(buf))])
            buf.clear()
            pos = 0
            spans = []
    if buf:
        yield _separate(bytes(buf), [*spans, (pos, len(buf))])


def _spool(source):
    # Autobahn's outputs.spool is a comma-separated stream of flat output
    # objects. A full line can exceed memory. Split at groups of 512 objects.
    buf = b''
    while chunk := source.read(_PIECE):
        buf += chunk
        start = 0
        for count, marker in enumerate(re.finditer(rb'}', buf), 1):
            if count % 512 == 0:
                yield _timed(buf[start:marker.end()])
                start = marker.end()
        buf = buf[start:]
        if len(buf) >= _PIECE:
            yield _timed(buf)
            buf = b''
    if buf:
        yield _timed(buf)


def _fields(source, opening, closing):
    """Share byte runs between field delimiters, even across read boundaries."""
    buf = b''
    inside = False
    while chunk := source.read(_PIECE):
        buf += chunk
        at = 0
        while True:
            token = closing if inside else opening
            boundary = buf.find(token, at)
            if boundary < 0:
                break
            end = boundary if inside else boundary + len(token)
            for offset in range(at, end, _PIECE):
                piece = buf[offset:min(end, offset + _PIECE)]
                yield _object(piece) if inside else piece
            at = end
            inside = not inside
        buf = buf[at:]
        # Leave enough lookahead to recognize a split delimiter. Full-sized
        # pieces are aligned to the field, not the observer's file offset.
        while len(buf) >= _PIECE + len(token):
            yield _object(buf[:_PIECE]) if inside else buf[:_PIECE]
            buf = buf[_PIECE:]
    if buf:
        yield _object(buf) if inside else buf


def _blocks(source, length=None):
    while length is None or length:
        raw = source.read(_PIECE if length is None else min(length, _PIECE))
        if not raw:
            return
        yield _object(raw)
        if length is not None:
            length -= len(raw)


def _wal(source):
    # mysticeti_wal.wal_entries: retain every CRC, record tag, local block
    # position, non-block record and mapping gap. Tag 3 prefixes the same block
    # bytes seen by peers under tag 1 with an observer-local u64.
    while True:
        left = _MAP - source.tell() % _MAP
        header = source.read(min(left, 16))
        if not header:
            return
        yield header
        if len(header) < 16:
            continue
        _, size, tag = struct.unpack('<QII', header)
        if size == 0:
            size = left
        if size < 16 or size > left:
            yield from _blocks(source)
            return
        if tag == 3 and size >= 24:
            prefix = source.read(8)
            if prefix:
                yield prefix
            size -= 8
        yield from _blocks(source, size - 16)


def _lanes(source):
    # lane_evidence.rs: fixed-int bincode Vec<(Header, Cert, Option<Cert>)>.
    # The body is shared even if observers kept different certificates. Any
    # unknown framing falls back to byte chunks from the last record boundary.
    count = source.read(8)
    if count:
        yield count
    if len(count) < 8:
        return
    for _ in range(int.from_bytes(count, 'little')):
        start = source.tell()
        # Tip (u32, u64, digest), parent digest, Vec length.
        head = source.read(84)
        if len(head) != 84:
            if head:
                yield head
            return
        body = bytearray(head)
        for _ in range(int.from_bytes(head[-8:], 'little')):
            width = source.read(8)
            size = int.from_bytes(width, 'little')
            if len(width) != 8 or size > _PIECE - len(body) - 8:
                break
            body.extend(width)
            body.extend(source.read(size))
        else:
            # Sig64 is serialized as bytes. Each non-empty certificate is
            # one phase tag plus 96 bytes, with a one-byte Option tag.
            sig = source.read(72)
            proof = source.read(98)
            if (len(sig) == 72 and int.from_bytes(sig[:8], 'little') == 64
                    and len(proof) == 98 and proof[-1] in (0, 1)):
                yield _object(bytes(body) + sig)
                yield proof + (source.read(97) if proof[-1] else b'')
                continue
        source.seek(start)
        break
    yield from _blocks(source)


def _reader(protocol, name):
    if protocol == 'delugi':
        if re.fullmatch(r'local-cohorts/replica-[0-9]+/(?:outputs|batches)-[0-9]+\.json', name):
            return _page
        return None
    if protocol in ('autobahn', 'autobahn-blips'):
        if re.fullmatch(r'observer/worker-[0-9]+/batch-[0-9a-f]{64}\.bin', name):
            return _blocks
        if name in ('observer/outputs.spool', 'ledger.json'):
            return _spool
    if protocol in ('simpleit-mempool', 'simpleit-dispersed'):
        if re.fullmatch(r'fixture/observer-[0-9]+/output\.jsonl', name):
            return _jsonl
    if protocol == 'commit-moonshot' and re.fullmatch(r'observer-[0-9]+/[^/]+', name):
        if name.endswith('/output.jsonl'):
            return lambda f: _fields(f, b'"request_ids":[', b']')
        if name.endswith('/evidence.json'):
            return lambda f: _fields(f, b'"block":', b',"proof":')
        if name.endswith('/lanes.bin'):
            return _lanes
    if protocol == 'mysticeti-c':
        if re.fullmatch(r'fixture/genesis/storage-[0-9]+/wal', name):
            return _wal
        if name == 'cohort.jsonl':
            return _cohort
    if (protocol in ('autobahn', 'autobahn-blips', 'simpleit-mempool', 'simpleit-dispersed', 'mysticeti-c')
            and re.fullmatch(r'cohorts/replica-[0-9]+/(?:outputs|batches)-[0-9]+\.json', name)):
        return _page
    return None


def handles(protocol, name):
    return _reader(protocol, name) is not None


def parts(protocol, name, source):
    yield from (_reader(protocol, name) or _blocks)(source)

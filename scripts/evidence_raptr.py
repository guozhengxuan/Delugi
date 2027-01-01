"""Lossless Raptr journal transport. This module never assigns output credit.

The hash of a shared batch covers its exact retained bytes. Every occurrence
keeps its own credit bits, including repeats. A source can supply a shorter
encoding only if expanding from *its own* planned.jsonl reproduces the same
bytes. The transport must check the batch hash after expansion and the original
file hash after restoration, before the unchanged native verifier runs.
"""
from array import array
import json
import os
import re
import stat
import struct

# JournalBatch is serialized directly by core/raptr/node/src/workload.rs.
# Its only array is the last field (transactions). Operate on byte spans so
# that untouched fields, ordering, timestamps, whitespace and newlines survive.
_MAX = 8 << 20
_BATCH = b'{"first_occurrence":'
_TXS = b',"transactions":['
_CREDIT = b',"own_credit":true'
_NO_CREDIT = b',"own_credit":false'
_FLAGS = re.compile(br',"own_credit":(true|false)')
_TX = re.compile(br'\{"eligible":true,"first_seen":(true|false),[^{}]*"sequence":([0-9]{1,10})\}')
# Header fields are version, expanded size, literal prefix size and supplier.
# Each little-endian 32-bit reference carries first_seen in its top bit.
_HEADER = struct.Struct('<3sIII')
_REF = struct.Struct('<I')
_FIRST = 1 << 31
_MAX_ROWS = 30_000_000  # sustained workload envelope across all origins


def _normalize(batch):
    if _CREDIT not in batch:
        return batch, b''
    normalized = batch.replace(_CREDIT, _NO_CREDIT)
    if _NO_CREDIT not in batch:
        return normalized, b'*'
    bits = bytearray()
    for i, match in enumerate(_FLAGS.finditer(batch)):
        if i % 8 == 0:
            bits.append(0)
        if match[1] == b'true':
            bits[i // 8] |= 1 << (i % 8)
    return normalized, b'+' + bits


def restore(normalized, overlay):
    """Apply only the submitting replica's exact own_credit flags."""
    if not 0 < len(normalized) <= _MAX or len(overlay) > _MAX:
        raise ValueError('Raptr batch exceeds transfer bounds')
    if not overlay:
        return normalized
    count = normalized.count(_NO_CREDIT)
    if not count or _CREDIT in normalized:
        raise ValueError('invalid normalized credit fields')
    if overlay == b'*':
        return normalized.replace(_NO_CREDIT, _CREDIT)
    if (not overlay.startswith(b'+') or len(overlay) != 1 + (count + 7) // 8
            or (count % 8 and overlay[-1] >> (count % 8))):
        raise ValueError('invalid Raptr credit bitmap')
    positions = iter(range(count))

    def credit(_):
        n = next(positions)
        return _CREDIT if overlay[1 + n // 8] & (1 << (n % 8)) else _NO_CREDIT

    return _FLAGS.sub(credit, normalized)


class PlanExpander:
    """One observer's plan, indexed lazily by sequence with 8 bytes per row."""
    def __init__(self, planned, replica):
        if type(replica) is not int or not 0 <= replica < 2**32:
            raise ValueError('invalid Raptr replica')
        self.path = planned
        self.replica = replica
        self.origin = b',"origin":' + str(replica).encode() + b','
        self.offsets = array('Q', [0])
        self.source = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.source is not None:
            self.source.close()

    def _row(self, sequence):
        if sequence >= _MAX_ROWS or self.path is None:
            raise ValueError('invalid Raptr plan reference')
        if self.source is None:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            self.source = os.fdopen(fd, 'rb')
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError('expected a regular Raptr plan')
        index = min(sequence, len(self.offsets) - 1)
        self.source.seek(self.offsets[index])
        while index <= sequence:
            raw = self.source.readline(_MAX + 1)
            if len(raw) > _MAX or not raw.endswith(b'\n'):
                raise ValueError('missing or oversized Raptr plan row')
            index += 1
            if index == len(self.offsets):
                self.offsets.append(self.offsets[-1] + len(raw))
        row = json.loads(raw)
        if (not isinstance(row, dict) or type(row.get('sequence')) is not int
                or row['sequence'] != sequence):
            raise ValueError('incorrect Raptr plan sequence')
        payload, identifier = row.get('native_transaction_bcs_hex'), row.get('request_id')
        if (not isinstance(payload, str) or not re.fullmatch('[0-9a-f]+', payload)
                or not isinstance(identifier, str) or not re.fullmatch('[0-9a-f]{64}', identifier)):
            raise ValueError('invalid Raptr planned transaction')
        return payload.encode(), identifier.encode()

    def expand(self, compact):
        """Recover the normalized batch using only the designated supplier."""
        if not _HEADER.size < len(compact) <= _MAX:
            raise ValueError('invalid Raptr reference length')
        version, size, prefix, supplier = _HEADER.unpack_from(compact)
        offset = prefix + _HEADER.size
        if (version != b'RP1' or supplier != self.replica or not len(compact) < size <= _MAX
                or offset >= len(compact) or (len(compact) - offset) % _REF.size):
            raise ValueError('invalid Raptr reference header')
        out = bytearray(compact[_HEADER.size:offset])
        if not out.startswith(_BATCH) or not out.endswith(_TXS):
            raise ValueError('invalid Raptr reference prefix')
        for (ref,) in _REF.iter_unpack(memoryview(compact)[offset:]):
            payload, identifier = self._row(ref & (_FIRST - 1))
            if len(out) > prefix:
                out.extend(b',')
            out.extend(b'{"eligible":true,"first_seen":')
            out.extend(b'true' if ref & _FIRST else b'false')
            out.extend(b',"native_transaction_bcs_hex":"' + payload + b'"')
            out.extend(self.origin)
            out.extend(b'"own_credit":false,"request_id":"' + identifier + b'","sequence":')
            out.extend(str(ref & (_FIRST - 1)).encode() + b'}')
            if len(out) + 2 > size:
                raise ValueError('Raptr expansion exceeds declared length')
        if len(out) + 2 != size:
            raise ValueError('Raptr expansion length mismatch')
        return bytes(out) + b']}'

    def compact(self, normalized):
        # Skip nonlocal batches without even opening planned.jsonl. The exact
        # comparison catches signature variants, reordered fields and missing,
        # malformed, foreign or ineligible transactions.
        if self.path is None or self.origin not in normalized:
            return None
        pos = normalized.find(_TXS)
        if pos < 0:
            return None
        pos += len(_TXS)
        candidate = bytearray(_HEADER.pack(b'RP1', len(normalized), pos, self.replica))
        candidate.extend(normalized[:pos])
        for match in _TX.finditer(normalized, pos):
            sequence = int(match[2])
            if sequence >= _MAX_ROWS:
                return None
            candidate.extend(_REF.pack(sequence | (_FIRST if match[1] == b'true' else 0)))
        if len(candidate) < len(normalized):
            try:
                if self.expand(candidate) == normalized:
                    return bytes(candidate)
            except (ValueError, RecursionError):
                pass
        return None


def expand(compact, planned, replica):
    with PlanExpander(planned, replica) as index:
        return index.expand(compact)


def parts(source, planned, replica):
    """Yield literal bytes or (normalized batch, overlay, optional plan encoding)."""
    with PlanExpander(planned, replica) as index:
        # The native writer caps each line at 64 MiB. A long section can
        # contain many batches. Never promote an oversized batch to an object.
        while line := source.readline(64 << 20):
            cursor = 0
            while True:
                start = line.find(_BATCH, cursor)
                end = line.find(b']}', start) if start >= 0 else -1
                literal_end = start if end >= 0 else len(line)
                for j in range(cursor, literal_end, _MAX):
                    yield line[j:min(j + _MAX, literal_end)]
                if end < 0:
                    break
                cursor = end + 2
                if cursor - start <= _MAX:
                    normalized, overlay = _normalize(line[start:cursor])
                    if len(normalized) <= _MAX:
                        yield normalized, overlay, index.compact(normalized)
                        continue
                for j in range(start, cursor, _MAX):
                    yield line[j:min(j + _MAX, cursor)]

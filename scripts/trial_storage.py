"""Bounded, relocatable campaign evidence. The caller binds the root file by SHA-256."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

# One regular file remains bounded, including legacy results. Larger JSON documents
# use an ordered, nonrecursive list of content hashes. No path comes from a trial.
FILE_BYTES = 128 * 1024**2
PART_BYTES = 32 * 1024**2
DOCUMENT_BYTES = 1024**3
MAX_PREFIX_ENTRIES = 64 * 1024**2
PARTS = 'trial_json_parts_v1'
PREFIX = 'replica_prefix_v1'
DIGEST = re.compile('[0-9a-f]{64}')


class CapacityError(ValueError):
    """A local storage policy was reached, distinct from changed or unsafe evidence."""


def regular_size(info):
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= FILE_BYTES:
        raise ValueError('bounded regular trial result required')
    return info.st_size


def _checked(path, digest, expected=None):
    regular_size(path.lstat())
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        size = regular_size(os.fstat(stream.fileno()))
        if expected is not None and expected != size:
            raise ValueError('trial part size changed')
        raw = stream.read(size + 1)
    if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('saved trial result changed')
    return raw


def _pack(value):
    if PARTS in value or PREFIX in value:
        raise ValueError('unexpected external trial evidence binding')
    rows = value.get('replica_evidence')
    if not isinstance(rows, list) or len(rows) < 2 or not all(
            isinstance(r, dict) and isinstance(r.get('prefix'), list) for r in rows):
        return value
    lengths = [len(r['prefix']) for r in rows]
    # Only exact overlapping sequences of digest strings may share storage.
    # Preserve inconsistent diagnostic evidence as-is, including empty prefixes.
    if sum(lengths) < 4096 or sum(lengths) > MAX_PREFIX_ENTRIES:
        return value
    reference = max((r['prefix'] for r in rows), key=len)
    if (not all(isinstance(d, str) and DIGEST.fullmatch(d) for d in reference)
            or any(r['prefix'] != reference[:n] for r, n in zip(rows, lengths))):
        return value
    records = [{k:v for k,v in r.items() if k != 'prefix'} for r in rows]
    return {**value, 'replica_evidence':records, PREFIX:[reference, lengths]}


def _unpack(value):
    if not isinstance(value, dict) or PARTS in value:
        raise ValueError('trial result object required')
    if PREFIX not in value:
        return value
    binding = value.pop(PREFIX)
    rows = value.get('replica_evidence')
    if not isinstance(binding, list) or len(binding) != 2:
        raise ValueError('invalid prefix binding')
    reference, lengths = binding
    if (not isinstance(rows, list) or not isinstance(reference, list) or not isinstance(lengths, list)
            or len(rows) != len(lengths) or len(rows) < 2
            or not all(isinstance(r, dict) and 'prefix' not in r for r in rows)
            or not all(type(n) is int and 0 <= n <= len(reference) for n in lengths)
            or max(lengths) != len(reference) or sum(lengths) > MAX_PREFIX_ENTRIES
            or not all(isinstance(d, str) and DIGEST.fullmatch(d) for d in reference)):
        raise ValueError('invalid prefix binding')
    for row, n in zip(rows, lengths):
        row['prefix'] = reference[:n]
    return value


def _part(path, digest):
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise ValueError('invalid trial part digest')
    return path.with_name(f'trial-{digest}.part')


def read(path, digest):
    path = Path(path)
    root = json.loads(_checked(path, digest))
    if isinstance(root, dict) and PARTS in root:
        parts, size = root[PARTS], root.get('bytes')
        if (set(root) != {PARTS, 'bytes'} or type(size) is not int
                or not FILE_BYTES < size <= DOCUMENT_BYTES or not isinstance(parts, list)
                or len(parts) != (size + PART_BYTES - 1) // PART_BYTES):
            raise ValueError('invalid trial part manifest')
        raw = bytearray()
        for part in parts:
            raw.extend(_checked(_part(path, part), part, min(PART_BYTES, size - len(raw))))
        root = json.loads(raw)
    return _unpack(root)


def write(path, value):
    """Publish the root last. Never accept a conflicting or linked existing part."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError('linked trial result')
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        temp = Path(directory) / 'result'
        size = 0
        with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
            for text in json.JSONEncoder(separators=(',', ':'), allow_nan=False).iterencode(_pack(value)):
                size += stream.write(text.encode())
                if size > DOCUMENT_BYTES:
                    raise CapacityError('trial evidence exceeds the document budget')
        if size > FILE_BYTES:
            parts = []
            with temp.open('rb') as stream:
                while chunk := stream.read(PART_BYTES):
                    digest = hashlib.sha256(chunk).hexdigest()
                    target = _part(path, digest)
                    part = Path(directory) / 'part'
                    part.write_bytes(chunk)
                    part.chmod(0o600)
                    try:
                        os.link(part, target)
                    except FileExistsError:
                        _checked(target, digest, len(chunk))
                    part.unlink()
                    parts.append(digest)
            temp.write_text(json.dumps({PARTS:parts, 'bytes':size}))
            regular_size(temp.stat())
        temp.replace(path)

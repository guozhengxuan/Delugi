"""Capture bounded, compressed evidence while live, replay only on the controller.

During the lease the controller selects suppliers from hash inventories and
records compressed streams and receipts. Replay uses one temporary object
index per trial and one expanded directory per concurrent replay worker.
"""
from __future__ import annotations

from contextlib import contextmanager
import gzip
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time

import counterpart_artifacts as artifacts
import deployment_prepare as prep
import runtime_evidence
import evidence_dedup
import unified_publication


def verifier(profile, binding, pin=None):
    """Require a source-matched controller release, never run downloaded binaries."""
    if profile == 'mysticeti-c':
        from baselines import mysticeti_wal
        mysticeti_wal.Ed25519Verifier()
        return {}
    if not isinstance(binding, dict) or set(binding) != {'binary', 'build_receipt'}:
        raise ValueError('missing native controller verifier')
    binary, receipt = (Path(binding[k]) for k in ('binary', 'build_receipt'))
    if any(p.is_symlink() or not p.is_absolute() for p in (binary, receipt)):
        raise ValueError('expected absolute, unlinked native verifier paths')
    products, record = artifacts.verify_receipt(receipt, profile)
    if (record['format'] != artifacts.UNIFIED_FORMAT or record['profile'] != 'release'
            or products['cli'] != binary.resolve(strict=True)):
        raise ValueError('expected a matching unified controller release')
    if pin is not None:
        source = unified_publication._source_pin(profile, record['sources'])
        if any(pin.get(k) != v for k, v in source.items()):
            raise ValueError('different controller and validator native sources')
    return products


# Fixed-size end receipt is outside gzip, removed on arrival. Its digest covers
# the exact stream including the nonce, role binding, per-file and chunk hashes.
_END = struct.Struct('>8sQ32s')


def send(root, names, output, metadata):
    with gzip.GzipFile(fileobj=output, mode='wb', compresslevel=1, mtime=0) as stream:
        record = runtime_evidence.pack(root, names, stream, metadata)
    output.write(_END.pack(b'DLGCAP01', record['bytes'], bytes.fromhex(record['sha256'])))


def download_group(output, protocol, jobs):
    """All observers must support the same format. Never retry a failed check as legacy."""
    if evidence_dedup.enabled(job[0] for job in jobs.values()):
        return evidence_dedup.collect(output, protocol, jobs)
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        return dict(zip(jobs, pool.map(lambda i: download(output, i, *jobs[i]), jobs), strict=True))


def download(output, i, connection, command, request, timeout):
    path = output / f'evidence-{i}.stream.gz'
    started = time.monotonic_ns()
    with path.open('x+b') as stream:
        connection.command(command, input=json.dumps(request).encode(), stdout=stream,
                           stderr=subprocess.PIPE, timeout=timeout)
        if stream.seek(0, os.SEEK_END) <= _END.size:
            raise ValueError('missing native capture receipt')
        size = stream.seek(-_END.size, os.SEEK_END)
        magic, length, digest = _END.unpack(stream.read(_END.size))
        if magic != b'DLGCAP01' or length == 0:
            raise ValueError('invalid native capture receipt')
        stream.truncate(size)
        os.fsync(stream.fileno())
    return {'archive_bytes': size, 'bytes': length, 'sha256': digest.hex(),
            'transfer_ns': time.monotonic_ns() - started}


@contextmanager
def extracted(output, i, transfer, metadata, archive=None):
    path = output / f'evidence-{i}.stream.gz'
    if path.is_symlink() or path.stat().st_size != transfer['archive_bytes']:
        raise ValueError('native compressed archive size changed')
    with tempfile.TemporaryDirectory(prefix=f'replay-{i}-', dir=output) as temporary:
        root = Path(temporary)
        started = time.monotonic_ns()
        if archive is not None:
            row = archive.extract(i, root, metadata)
        else:
            with gzip.open(path, 'rb') as stream:
                row = runtime_evidence.unpack(stream, root, expected_metadata=metadata,
                                              expected_sha256=transfer['sha256'])
        if row['bytes'] != transfer['bytes']:
            raise ValueError('native capture receipt length differs')
        opened = time.monotonic_ns()
        yield root, row
        transfer.update(unpack_ns=opened-started, replay_ns=time.monotonic_ns()-opened)


def load_plan(output, result, keys):
    path = output / 'plan.json'
    if result.get('status') != 'captured' or path.is_symlink() or prep.sha(path) != result['plan_sha256']:
        raise ValueError('unconfirmed native capture or plan digest changed')
    plan = json.loads(path.read_bytes())
    ids = list(range(len(plan['hosts'])))
    if (plan.get('defer_verification') is not True or plan['nonce'] != result['nonce']
            or [h['replica'] for h in plan['hosts']] != ids):
        raise ValueError('native capture plan mismatch')
    # Result persistence stringifies integer member keys. Reject aliasing.
    cpu = ('cpu_resources',) if any('affinity' in h['budget'] for h in plan['hosts']) else ()
    if not cpu and 'cpu_resources' in result:
        raise ValueError('unexpected CPU treatment in native capture')
    for key in (*keys, *cpu, 'cleanup', 'transfers'):
        if {str(i) for i in result[key]} != set(map(str, ids)) or len(result[key]) != len(ids):
            raise ValueError('incomplete native capture inventory')
        result[key] = {int(k): v for k, v in result[key].items()}
    if cpu:
        import cpu_pilot
        for i in ids:
            if result['cpu_resources'][i] != cpu_pilot.supervisor(output/f'supervisor-{i}.log', plan['nonce']):
                raise ValueError('CPU receipt differs from the captured supervisor')
    return plan

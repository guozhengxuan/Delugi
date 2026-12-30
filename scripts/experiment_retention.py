"""Retire scratch files in one newly owned, finalized experiment directory.

The controller calls this after the last evidence consumer, never the child
worker. Do not follow paths found in results, manifests or build receipts.
"""
from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import re
import stat
import sys

import trial_storage


# Cleanup is intentionally limited to generated names. Unknown files, reports,
# failure diagnostics and the evidence needed to authenticate aggregates stay.
_JOURNALS = {
    'planned.jsonl', 'requests.jsonl', 'output.jsonl', 'outputs.jsonl', 'decisions.jsonl',
    'slots.jsonl', 'available.jsonl', 'cohort.jsonl', 'checkpoints.jsonl', 'control.jsonl',
    'latency-trace.json', 'lane-trace.json', 'lanes.bin', 'journal.jsonl', 'events.jsonl',
    'receipts.jsonl', 'commits.jsonl', 'transactions.jsonl', 'ingress.jsonl',
}
_STORAGE = re.compile(r'store(?:-\d+(?:-primary|-worker-\d+)?)?|storage-\d+|record-storage|rocksdb|db')
_PAYLOAD = re.compile(r'(?:(?:batch|header|payload)-)?[0-9a-f]{64}\.bin|slot-\d+\.bin')
_COHORT = re.compile(r'(?:requests|batches|outputs)(?:-\d+\.json|\.index\.jsonl)')
_LOG = re.compile(
    r'(?:application|node|primary|validator|supervisor|worker)(?:-\d+){0,2}\.log'
    r'|replica-\d+\.(?:stdout|observed)\.jsonl|process-\d+\.stdout')
_SKIP = {'.git', 'failure-logs', 'specification', 'snapshot', 'source'}
_PUBLIC = {'committee.json', 'threshold-public.json', 'public.json', 'public-config.json'}
_REPORTS = {'result.json', 'qualification.json', 'summary.json', 'manifest.json'}


def _category(parts, name):
    if {'keys', 'private-keys', 'private-tls', 'native-keys'}.intersection(parts):
        return None if name in _PUBLIC else 'trial_secrets'
    if re.fullmatch(r'private-config-\d+\.yaml|(?:key|secret)-\d+\.json', name):
        return 'trial_secrets'
    if any(_STORAGE.fullmatch(s) for s in parts) and not name.endswith((
            '.json', '.yaml', '.yml', '.toml', '.csv', '.png', '.svg', '.pdf', '.md', '.html')):
        return 'database'
    if name in _JOURNALS or _LOG.fullmatch(name) or name in ('controller.log', 'host-events.jsonl'):
        return 'journals'
    if re.fullmatch(r'(?:cohort|plan|ingress|output|stages)-\d+\.jsonl', name) or (
            'ingress' in parts and re.fullmatch(r'\d+\.jsonl', name)):
        return 'journals'
    if name.endswith(('.sqlite', '.sqlite-wal', '.sqlite-shm', '.sqlite-journal', '.spool')):
        return 'database'
    if name in ('runtime.tar', 'runtime.tar.gz') or (
            'artifact' in parts and name in ('raptr-shared-node', 'native-source.tar')):
        return 'trial_build'
    if _PAYLOAD.fullmatch(name) or name.endswith('.bits') or _COHORT.fullmatch(name):
        return 'payloads'
    if (re.fullmatch(r'evidence(?:-\d+)?\.stream(?:\.gz)?|ledger-\d+\.json', name)
            or (name == 'ledger.json' and parts and re.fullmatch(r'(?:host-)?\d+', parts[-1]))
            or (name == 'evidence.json' and any(re.fullmatch(r'observer(?:-\d+)?', s) for s in parts))
            or ('causal-traces' in parts and re.fullmatch(r'replica-\d+\.json', name))):
        return 'replay'
    return None


def _check_report(root, report, sha256, isolated_failure):
    if (report.parent != root or report.name not in _REPORTS or root.resolve() != root
            or root == root.parent):
        raise ValueError('expected a direct trial report in an unlinked output directory')
    # Also validate each referenced part and TCP sidecar before removing any input.
    value = trial_storage.read(report, sha256)
    if value.get('status') not in ('passed', 'verified', 'completed') and not (
            isolated_failure and value.get('status') == 'failed'):
        raise ValueError('trial not finalized')
    if 'tcp_window_sha256' in value:
        trial_storage.read(root / 'tcp-window.json', value['tcp_window_sha256'])
    if 'uniform_proxy' in value:
        proxy = root / 'trial/proxy.json'
        if (proxy.resolve() != proxy or not proxy.is_file()
                or trial_storage._digest(proxy) != value['uniform_proxy']['report_sha256']):
            raise ValueError('proxy evidence missing or changed')


def _trace_summary(fd, name):
    """Preserve Raptr's aggregate timing header without loading the event stream."""
    import raptr_trace
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as stream:
        line = stream.readline(raptr_trace.LINE_LIMIT + 1)
    if not line.endswith(raptr_trace._HEADER_END):
        return  # The legacy unframed trace is reduced by the runner.
    header = json.loads(line[:-len(raptr_trace._HEADER_END)] + b'}')
    target = os.open('latency-summary.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
    with os.fdopen(target, 'w') as dest:
        json.dump(header, dest, allow_nan=False)


def _retire(fd, parts, receipt, *, keep_measurements=False):
    """Anchor every operation to an open directory, even for nested stores."""
    device = os.fstat(fd).st_dev
    changed = False
    with os.scandir(fd) as entries:
        for entry in entries:
            name = entry.name
            if name in _SKIP or entry.is_symlink():
                continue
            if entry.is_dir(follow_symlinks=False):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    if os.fstat(child).st_dev != device:
                        continue
                    emptied = _retire(child, (*parts, name), receipt, keep_measurements=keep_measurements)
                finally:
                    os.close(child)
                if emptied:
                    os.rmdir(name, dir_fd=fd)
                    changed = True
                continue
            kind = _category(parts, name)
            if not kind:
                continue
            # Robustness trials need the per-origin time series and event joins
            # after aggregate reduction. Preserve these, never private key files.
            if keep_measurements and (
                    kind == 'replay' or
                    (kind == 'journals' and name in _JOURNALS | {'host-events.jsonl'}) or
                    (kind == 'payloads' and _COHORT.fullmatch(name))):
                receipt['measurements_retained'] += 1
                continue
            info = entry.stat(follow_symlinks=False)
            if stat.S_ISREG(info.st_mode):
                if name == 'latency-trace.json':
                    _trace_summary(fd, name)
                os.unlink(name, dir_fd=fd)
                receipt['by_category'][kind] += 1
                receipt['removed_files'] += 1
                receipt['logical_bytes'] += info.st_size
                changed = True
    return changed and not os.listdir(fd)


def finish(root, *, report, sha256, isolated_failure=False, keep_measurements=False):
    """Best effort, after verification and process isolation by the owning runner.

    A cleanup error is visible without turning an accepted result into a failed
    trial, interrupting a later rate, or getting in the way of fleet teardown.
    """
    root, report = Path(root).absolute(), Path(report).absolute()
    receipt = dict(schema=1, status='deferred', report=report.name, report_sha256=sha256,
                   by_category=Counter(), removed_files=0, logical_bytes=0)
    if keep_measurements:
        receipt['measurements_retained'] = 0
    try:
        _check_report(root, report, sha256, isolated_failure)
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            # A trial is finalized once. Never revisit files added during analysis.
            marker = os.open('retention.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
            with os.fdopen(marker, 'w') as log:
                try:
                    _retire(fd, (), receipt, keep_measurements=keep_measurements)
                    receipt['status'] = 'completed'
                except (OSError, ValueError, RecursionError) as error:
                    receipt.update(status='partial', error=type(error).__name__)
                json.dump(receipt, log, indent=2)
        finally:
            os.close(fd)
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        receipt.update(status='deferred', error=type(error).__name__)
    if receipt['status'] != 'completed':
        print(f"Experiment cleanup {receipt['status']} for {root.name} ({receipt['error']})", file=sys.stderr)
    return receipt

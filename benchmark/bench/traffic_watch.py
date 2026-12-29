"""Controller-side physical NIC metering for fresh, dedicated Linux leases.

Each poll challenges all hosts over persistent, host-key-checked SSH sessions.
Counters include traffic before the first poll. RX + TX at 80 fen per decimal
GB is the four-host estimate. The 50-host supervisor prices host deltas
separately. Neither estimate is a provider billing record.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shlex
import subprocess
import time

from .config import ROOT  # Make the repository's deployment scripts importable.
from remote_deployment import ssh_arguments

_WORKER = """
import select, sys, time
from pathlib import Path
nic = Path('/sys/class/net') / sys.argv[1]
while select.select([sys.stdin], [], [], 30)[0]:
    challenge = sys.stdin.readline(64).strip()
    if not challenge:
        break
    if not (nic / 'device').exists() or (nic / 'operstate').read_text().strip() != 'up':
        raise SystemExit(1)
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    counters = [int((nic / key).read_text()) for key in
                ('ifindex', 'statistics/rx_bytes', 'statistics/tx_bytes')]
    # refresh-guest-gate
    print(challenge, boot, *counters, time.monotonic_ns(), flush=True)
"""


def _start(host, interface, *, gcp=False):
    worker = _WORKER
    if gcp:
        raise ValueError('GCP monitoring is on the separate provider branch')
    command = shlex.join([host['python_executable'], '-I', '-B', '-u', '-c', worker, interface])
    return subprocess.Popen([*ssh_arguments(host), '-T', '--', host['ssh'], command],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, bufsize=0)


def _sample(line, challenge, previous):
    fields = line.split()
    if (len(fields) != 6 or fields[0] != challenge or
            not re.fullmatch(rb'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', fields[1])
            or any(not n.isdigit() or len(n) > 20 or int(n) >= 2**64 for n in fields[2:])):
        raise RuntimeError('invalid traffic heartbeat')
    boot = fields[1].decode('ascii')
    index, rx, tx, stamp = map(int, fields[2:])
    if not index or not stamp:
        raise RuntimeError('invalid traffic interface or clock')
    if previous and (boot != previous['boot_id'] or index != previous['ifindex'] or
                     stamp <= previous['monotonic_ns'] or rx < previous['rx_bytes'] or
                     tx < previous['tx_bytes']):
        raise RuntimeError('traffic identity, clock or counter discontinuity')
    return dict(boot_id=boot, ifindex=index, monotonic_ns=stamp, rx_bytes=rx,
                tx_bytes=tx, total_bytes=rx + tx)


def _totals(samples):
    rx = sum(item['rx_bytes'] for item in samples)
    tx = sum(item['tx_bytes'] for item in samples)
    return dict(rx_bytes=rx, tx_bytes=tx, total_bytes=rx + tx,
                traffic_fen=((rx + tx) * 80 + 999_999_999) // 1_000_000_000)


class TrafficWatch:
    """Single-use context. Any poll or enrollment error invalidates the watch."""

    def _hosts(self, hosts):
        # Independent regions join in readiness order. Keep the session index
        # stable without changing the plan's replica numbers in the receipts.
        hosts = list(hosts)
        replicas = [h['replica'] for h in hosts]
        if (not hosts or len({h['ssh'] for h in hosts}) != len(hosts) or len(set(replicas)) != len(hosts)
                or any(type(h['replica']) is not int or not h['region'] for h in hosts)):
            raise ValueError('traffic watch needs unique replica hosts and regions')
        if self.replica_regions is None:
            if sorted(replicas) != list(range(len(hosts))):
                raise ValueError('traffic watch needs contiguous replica numbers')
            return sorted(hosts, key=lambda h: h['replica'])
        if any(not 0 <= i < len(self.replica_regions) or self.replica_regions[i] != h['region']
               for i, h in zip(replicas, hosts)):
            raise ValueError('traffic watch placement differs from plan')
        return hosts

    def __init__(self, hosts, interface, receipt_path, *, startup_s=15, timeout_s=4, max_gap_s=6,
                 gcp=False, replica_regions=None):
        self.replica_regions = replica_regions
        self.hosts = self._hosts(hosts)
        self.gcp = gcp
        interfaces = interface if gcp else [interface] * len(hosts)
        if (not isinstance(interfaces, list) or len(interfaces) != len(hosts)
                or any(dev == 'lo' or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', dev)
                       for dev in interfaces)):
            raise ValueError('invalid physical interface')
        self.interfaces = interfaces
        self.interface, self.path = interface, Path(receipt_path)
        self.startup_s, self.timeout_s, self.max_gap_s = startup_s, timeout_s, max_gap_s
        self.children = []
        self.receipt = None
        self.last = None
        self.timeout_detail = None
        # Opt in only for an enrolled fleet. A late response must still
        # answer this poll's nonce on the original SSH session.
        self.single_late_s = 0
        self.active = False

    def __enter__(self):
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        self.receipt = os.fdopen(fd, 'w', encoding='utf-8')
        try:
            for host, dev in zip(self.hosts, self.interfaces):
                self.children.append(_start(host, dev, gcp=self.gcp))
            self.active = True
            return self
        except BaseException:
            self.close()
            raise

    def __exit__(self, *exc):
        self.close()

    def extend(self, hosts):
        """Append a newly authenticated region, retaining all existing sessions."""
        if self.gcp or not self.active or not self.last:
            raise RuntimeError('traffic watch has no valid first sample')
        self.active = False
        hosts = self._hosts(hosts)
        n = len(self.hosts)
        if len(hosts) <= n or hosts[:n] != self.hosts:
            raise ValueError('traffic watch cannot replace an existing host')
        for host in hosts[n:]:
            self.children.append(_start(host, self.interface))
        self.hosts = hosts
        self.active = True

    def close(self):
        self.active = False
        for proc in self.children:
            proc.terminate()
        deadline = time.monotonic() + 0.5
        for proc in self.children:
            try:
                proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            proc.stdin.close()
            proc.stdout.close()
        self.children.clear()
        if self.receipt:
            self.receipt.close()

    def _read(self, deadline, hard_deadline):
        delayed = None
        challenge = secrets.token_hex(16).encode('ascii')
        lines = [b''] * len(self.hosts)
        samples = [None] * len(self.hosts)
        boots = set()
        previous = self.last['hosts'] if self.last else []
        with selectors.DefaultSelector() as selector:
            for i, proc in enumerate(self.children):
                selector.register(proc.stdout, selectors.EVENT_READ, i)
                if proc.stdin.write(challenge + b'\n') != len(challenge) + 1:
                    raise RuntimeError('traffic heartbeat write failed')
            while selector.get_map():
                remaining = (deadline - time.monotonic_ns()) / 1e9
                if remaining <= 0:
                    slots = [key.data for key in selector.get_map().values()]
                    pending = sorted(self.hosts[i]['replica'] for i in slots)
                    # Keep the selector, challenge and partial lines intact.
                    # One absolute extension, never a new request or a stale sample.
                    regions = {self.hosts[i]['region'] for i in slots}
                    if len(regions) == 1 and deadline < hard_deadline:
                        delayed = (next(iter(regions)), pending)
                        deadline = hard_deadline
                        continue
                    sequence = self.last['sequence'] + 1 if self.last else 1
                    self.timeout_detail = dict(sequence=sequence, pending_replicas=pending)
                    raise TimeoutError(f'traffic heartbeat timeout at poll {sequence}, pending replicas {pending}')
                events = selector.select(remaining)
                # A ready event can be delivered just after the soft deadline.
                # Re-evaluate the pending set before consuming it.
                if time.monotonic_ns() >= deadline:
                    continue
                for key, _ in events:
                    i = key.data
                    replica = self.hosts[i]['replica']
                    data = os.read(key.fd, 256)
                    lines[i] += data
                    if not data or len(lines[i]) > 256:
                        raise RuntimeError(f'traffic heartbeat lost or oversized for replica {replica}')
                    if b'\n' in data:
                        if not lines[i].endswith(b'\n') or lines[i].count(b'\n') != 1:
                            raise RuntimeError('unexpected traffic heartbeat data')
                        sample = _sample(lines[i], challenge, previous[i] if i < len(previous) else None)
                        if sample['boot_id'] in boots:
                            raise RuntimeError('duplicate host boot identity')
                        boots.add(sample['boot_id'])
                        samples[i] = dict(sample, replica=replica, region=self.hosts[i]['region'])
                        selector.unregister(key.fd)
        if any(proc.poll() is not None for proc in self.children):
            raise RuntimeError('traffic monitor SSH session ended')
        return samples, delayed

    def poll(self):
        if not self.active:
            raise RuntimeError('traffic watch is inactive')
        self.active = False  # Only a complete, recorded heartbeat permits another poll.
        start = time.monotonic_ns()
        joining = not self.last or len(self.last['hosts']) < len(self.hosts)
        deadline = start + int((self.startup_s if joining else self.timeout_s) * 1e9)
        if self.last:
            deadline = min(deadline, self.last['monotonic_ns'] + int(self.max_gap_s * 1e9))
            if start >= deadline:
                raise TimeoutError('traffic polling gap')
        hard_deadline = deadline
        if (not joining and self.single_late_s and 'delayed_replicas' not in self.last
                and 'delayed_replica' not in self.last):
            hard_deadline = min(start + int((self.timeout_s + self.single_late_s) * 1e9),
                                self.last['monotonic_ns'] + int(self.max_gap_s * 1e9))
        samples, delayed = self._read(deadline, hard_deadline)
        regions = {r: _totals([h for h in samples if h['region'] == r])
                   for r in sorted({h['region'] for h in samples})}
        row = dict(_totals(samples), hosts=samples, regions=regions, interface=self.interface,
                   sequence=self.last['sequence'] + 1 if self.last else 1,
                   started_ns=start, monotonic_ns=time.monotonic_ns(), unix_ns=time.time_ns(),
                   joining=joining, traffic_model='physical-rx-plus-tx-80-fen-per-gb')
        if self.gcp:
            row['traffic_model'] = 'gcp-physical-nic-source-tx'
            for totals in (row, *regions.values()):
                totals.pop('traffic_fen')
        if delayed is not None:
            row['delayed_region'], replicas = delayed
            row['delayed_replicas'] = replicas
            if len(replicas) == 1:
                row['delayed_replica'] = replicas[0]  # Legacy single-host readers.
            row['poll_duration_ms'] = (row['monotonic_ns'] - start) / 1e6
            deadline = hard_deadline
        self.receipt.write(json.dumps(row, separators=(',', ':')) + '\n')
        self.receipt.flush()
        os.fsync(self.receipt.fileno())
        if time.monotonic_ns() > deadline:
            raise TimeoutError('traffic heartbeat late')
        self.last = row
        self.active = True
        return row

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
    print(challenge, boot, *counters, time.monotonic_ns(), flush=True)
"""


def _start(host, interface):
    command = shlex.join([host['python_executable'], '-I', '-B', '-u', '-c', _WORKER, interface])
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

    @staticmethod
    def _hosts(hosts):
        hosts = sorted(hosts, key=lambda h: h['replica'])
        if (not hosts or len({h['ssh'] for h in hosts}) != len(hosts)
                or any(type(h['replica']) is not int or h['replica'] != i or not h['region']
                       for i, h in enumerate(hosts))):
            raise ValueError('traffic watch needs unique replica hosts and regions')
        return hosts

    def __init__(self, hosts, interface, receipt_path, *, startup_s=15, timeout_s=4, max_gap_s=6):
        self.hosts = self._hosts(hosts)
        if interface == 'lo' or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}', interface):
            raise ValueError('invalid physical interface')
        self.interface, self.path = interface, Path(receipt_path)
        self.startup_s, self.timeout_s, self.max_gap_s = startup_s, timeout_s, max_gap_s
        self.children = []
        self.receipt = None
        self.last = None
        self.timeout_detail = None
        self.active = False

    def __enter__(self):
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        self.receipt = os.fdopen(fd, 'w', encoding='utf-8')
        try:
            for host in self.hosts:
                self.children.append(_start(host, self.interface))
            self.active = True
            return self
        except BaseException:
            self.close()
            raise

    def __exit__(self, *exc):
        self.close()

    def extend(self, hosts):
        """Append a newly authenticated region, retaining all existing sessions."""
        if not self.active or not self.last:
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

    def _read(self, deadline):
        challenge = secrets.token_hex(16).encode('ascii')
        lines = [b''] * len(self.hosts)
        with selectors.DefaultSelector() as selector:
            for i, proc in enumerate(self.children):
                selector.register(proc.stdout, selectors.EVENT_READ, i)
                if proc.stdin.write(challenge + b'\n') != len(challenge) + 1:
                    raise RuntimeError('traffic heartbeat write failed')
            while selector.get_map():
                remaining = (deadline - time.monotonic_ns()) / 1e9
                if remaining <= 0:
                    pending = sorted(key.data for key in selector.get_map().values())
                    sequence = self.last['sequence'] + 1 if self.last else 1
                    self.timeout_detail = dict(sequence=sequence, pending_replicas=pending)
                    raise TimeoutError(f'traffic heartbeat timeout at poll {sequence}, pending replicas {pending}')
                for key, _ in selector.select(remaining):
                    i = key.data
                    data = os.read(key.fd, 256)
                    lines[i] += data
                    if not data or len(lines[i]) > 256:
                        raise RuntimeError(f'traffic heartbeat lost or oversized for replica {i}')
                    if b'\n' in data:
                        if not lines[i].endswith(b'\n') or lines[i].count(b'\n') != 1:
                            raise RuntimeError('unexpected traffic heartbeat data')
                        selector.unregister(key.fd)
        if any(proc.poll() is not None for proc in self.children):
            raise RuntimeError('traffic monitor SSH session ended')
        previous = self.last['hosts'] if self.last else []
        return [dict(_sample(lines[i], challenge, previous[i] if i < len(previous) else None),
                     replica=i, region=host['region']) for i, host in enumerate(self.hosts)]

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
        samples = self._read(deadline)
        if len({h['boot_id'] for h in samples}) != len(samples):
            raise RuntimeError('duplicate host boot identity')
        regions = {r: _totals([h for h in samples if h['region'] == r])
                   for r in sorted({h['region'] for h in samples})}
        row = dict(_totals(samples), hosts=samples, regions=regions, interface=self.interface,
                   sequence=self.last['sequence'] + 1 if self.last else 1,
                   started_ns=start, monotonic_ns=time.monotonic_ns(), unix_ns=time.time_ns(),
                   joining=joining, traffic_model='physical-rx-plus-tx-80-fen-per-gb')
        self.receipt.write(json.dumps(row, separators=(',', ':')) + '\n')
        self.receipt.flush()
        os.fsync(self.receipt.fileno())
        if time.monotonic_ns() > deadline:
            raise TimeoutError('traffic heartbeat late')
        self.last = row
        self.active = True
        return row

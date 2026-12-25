"""One Linux namespace, one trial. Parent closes stdin on loss of supervision."""
from tcp_window_sampler import Sampler

import fcntl
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time


SYSCTL = Path('/proc/sys/net/ipv4/tcp_slow_start_after_idle')
COLUMNS = ('connections', 'active_peers', 'cwnd_segments_min', 'cwnd_segments_max',
           'cwnd_segments_sum', 'tx_queue_bytes', 'rtt_us_sum', 'retrans_out_segments',
           'queued_connections', 'queued_cwnd_segments_sum')
TRACE_LIMIT = 4096
MAX_SECONDS = 1800


def read_policy():
    value = SYSCTL.read_text().strip()
    if value not in ('0', '1'):
        raise ValueError('invalid Linux tcp_slow_start_after_idle')
    return int(value)


def set_policy(value):
    if os.geteuid() == 0:
        SYSCTL.write_text(f'{value}\n')
    else:
        # Never elevate the observer or a caller-supplied program.
        subprocess.run(['/usr/bin/sudo', '-n', '/usr/sbin/sysctl', '-q', '-w',
                        f'net.ipv4.tcp_slow_start_after_idle={value}'], check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=5)


class Policy:
    def __init__(self, retain, writable):
        self.desired = None if retain is None else int(not retain)
        self.writable = writable

    def __enter__(self):
        # A network namespace handle is shared by processes in this namespace.
        # No persistent sysctl.d file or world-writable lock path.
        self.lock = os.open('/proc/self/ns/net', os.O_RDONLY)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.original = read_policy()
            self.effective = self.original if self.desired is None else self.desired
            self.changed = self.original != self.effective
            if self.changed and not self.writable:
                raise RuntimeError('preconfigure the requested TCP policy in an isolated Linux namespace')
            try:
                if self.changed:
                    set_policy(self.effective)
                self.verify()
            except BaseException:
                self.restore()
                raise
            return self
        except BaseException:
            os.close(self.lock)
            raise

    def verify(self):
        if read_policy() != self.effective:
            raise RuntimeError('TCP policy changed or failed readback')

    def restore(self):
        # Restore even if a read failed immediately after the write.
        if self.changed:
            set_policy(self.original)
        if read_policy() != self.original:
            raise RuntimeError('TCP policy restoration failed')

    def __exit__(self, *args):
        try:
            self.restore()
        finally:
            os.close(self.lock)


def emit(value):
    print(json.dumps(value, separators=(',', ':'), allow_nan=False), flush=True)


def run(request):
    options = request['policy']
    interval = options['sample_ms'] / 1000
    volatile = []
    interrupted = False

    def cancel(*_):
        nonlocal interrupted
        interrupted = True

    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, cancel)
    with Policy(options['retain_after_idle'], request['writable']) as policy:
        sampler = Sampler(request['local_ips'], request['peer_ips']) if interval else None
        start = time.monotonic()
        deadline = start + MAX_SECONDS
        next_tick = start
        ready = False
        while not interrupted:
            now = time.monotonic()
            if now >= deadline:
                raise TimeoutError('TCP guard lease expired')
            policy.verify()
            if sampler and now >= next_tick:
                tick = sampler.sample()
                if tick['connections'] and len(volatile) < TRACE_LIMIT:
                    volatile.append([int(now * 1e6), *(tick[c] for c in COLUMNS)])
                next_tick = max(next_tick + interval, time.monotonic() + 0.001)
            if not ready:
                emit(dict(ready=True, original=policy.original, effective=policy.effective))
                ready = True
            wait = min(1, max(0, next_tick - time.monotonic())) if sampler else 1
            if select.select([0], [], [], wait)[0]:
                if os.read(0, 1) != b'X':
                    raise RuntimeError('TCP controller disconnected')
                break
        if interrupted:
            raise RuntimeError('TCP guard interrupted')
        policy.verify()
        end = time.monotonic()
        summary = sampler.summary() if sampler else None
    # Signal success only after the original sysctl has been read back.
    emit(dict(original=policy.original, effective=policy.effective, restored=policy.original,
              start_us=int(start * 1e6), end_us=int(end * 1e6), summary=summary, trace=volatile))


if __name__ == '__main__':
    try:
        run(json.loads(sys.stdin.buffer.readline(8192)))
    except Exception as error:
        emit(dict(error=f'{type(error).__name__}: {error}'[:350]))
        sys.exit(1)

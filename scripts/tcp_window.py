"""Run a guarded Linux TCP experiment around any protocol's existing workload."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import subprocess
import sys
import time

from compact_campaign import tcp_window as settings
from tcp_window_guard import COLUMNS, TRACE_LIMIT

HERE = Path(__file__).resolve().parent
SCHEMA = 'linux-tcp-window-v1'


def source():
    # Use the controller's exact helper code even with prebuilt native archives.
    guard = (HERE / 'tcp_window_guard.py').read_text()
    sampler = (HERE / 'tcp_window_sampler.py').read_text()
    marker = 'from tcp_window_sampler import Sampler'
    if guard.count(marker) != 1:
        raise RuntimeError('invalid TCP guard source')
    return guard.replace(marker, sampler, 1)


def commands(hosts, policy, code):
    """One guard per Linux network namespace. Local runs never write sysctls."""
    if hosts is None:
        if sys.platform != 'linux':
            raise ValueError('tcp_window needs Linux. Use an isolated Linux test container for loopback.')
        req = dict(local_ips=['127.0.0.1'], peer_ips=['127.0.0.1'], writable=False, policy=policy)
        yield [sys.executable, '-I', '-u', '-c', code], req
        return
    import deployment_prepare
    from remote_deployment import ssh_arguments
    deployment_prepare.validate_hosts({'schema': 1, 'hosts': hosts})
    hosts = sorted(hosts, key=lambda h: h['replica'])
    ips = [h['advertised'].rsplit(':', 1)[0] for h in hosts]
    if len(set(ips)) != len(ips):
        raise ValueError('TCP monitoring requires distinct advertised validator IPs')
    for i, host in enumerate(hosts):
        req = dict(local_ips=[ips[i]], peer_ips=ips[:i] + ips[i+1:], policy=policy,
                   writable=host['budget']['enforcement'] == 'dedicated_host')
        python = host.get('python_executable', 'python3')
        yield ssh_arguments(host) + [host['ssh'], shlex.join([python, '-I', '-u', '-c', code])], req


def receive(process, timeout, limit):
    deadline = time.monotonic() + timeout
    buf = bytearray()
    while not buf.endswith(b'\n'):
        if not select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
            raise TimeoutError('TCP observer did not respond')
        part = os.read(process.stdout.fileno(), 65536)
        if not part or len(buf) + len(part) > limit:
            raise RuntimeError('lost or oversized TCP observer response')
        buf.extend(part)
    data = json.loads(buf)
    if 'error' in data:
        raise RuntimeError(data['error'])
    return data


class Session:
    def __init__(self, command, request):
        self.command = command
        self.request = request
        self.process = None
        self.ready = None

    def start(self):
        self.process = p = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                             stderr=subprocess.DEVNULL, bufsize=0)
        p.stdin.write(json.dumps(self.request).encode() + b'\n')
        self.ready = receive(p, 45, 1024)
        retain = self.request['policy']['retain_after_idle']
        if (self.ready.get('ready') is not True or self.ready.get('effective') not in (0, 1)
                or (retain is not None and self.ready['effective'] != int(not retain))):
            raise RuntimeError('TCP setting not confirmed before startup')

    def close(self):
        p = self.process
        if p is None:
            return
        try:
            if self.ready is None:
                p.stdin.close()  # EOF also rolls back an in-progress setup.
                p.wait(timeout=15)
                return
            p.stdin.write(b'X')
            report = receive(p, 30, 2 * 1024 * 1024)
            if p.wait(timeout=10) or any(report[k] != self.ready[k] for k in ('original', 'effective')):
                raise RuntimeError('inconsistent TCP observer exit')
            return report
        finally:
            p.stdin.close()
            p.stdout.close()
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


def parallel(sessions, action):
    # Submit every cleanup before propagating any individual failure.
    with ThreadPoolExecutor(max_workers=len(sessions)) as pool:
        futures = [pool.submit(action, session) for session in sessions]
        return [f.result() for f in futures]


def observe(policy, hosts, operation):
    policy = settings(policy)
    code = source()
    sessions = [Session(*args) for args in commands(hosts, policy, code)]
    try:
        parallel(sessions, Session.start)
        result = operation()
    finally:
        observations = parallel(sessions, Session.close)
    report = dict(schema=SCHEMA, policy=policy, scope='loopback' if hosts is None else 'replica-ips',
                  trace_columns=['monotonic_us', *COLUMNS], trace_limit=TRACE_LIMIT,
                  observer_sha256=hashlib.sha256(code.encode()).hexdigest(), hosts=observations)
    check(report, policy, 1 if hosts is None else len(hosts), hosts is None)
    return result, report


def check(report, expected, nodes, local):
    """Bind to the plan on live collection, replay and resume."""
    if expected is None and report is None:
        return
    if (not isinstance(report, dict) or expected is None or report.get('schema') != SCHEMA
            or settings(report.get('policy')) != expected
            or not re.fullmatch('[0-9a-f]{64}', report.get('observer_sha256', ''))
            or report.get('trace_columns') != ['monotonic_us', *COLUMNS]
            or report.get('trace_limit') != TRACE_LIMIT
            or report.get('scope') != ('loopback' if local else 'replica-ips')
            or not isinstance(report.get('hosts'), list)
            or len(report.get('hosts', [])) != (1 if local else nodes)):
        raise ValueError('TCP window evidence missing or different from campaign')
    retain = expected['retain_after_idle']
    for host in report['hosts']:
        original = host['original']
        target = original if retain is None else int(not retain)
        if (any(type(host[k]) is not int for k in ('original','effective','restored','start_us','end_us'))
                or original not in (0, 1) or host['effective'] != target or (local and original != target)
                or host['restored'] != original or host['end_us'] < host['start_us']):
            raise ValueError('TCP policy verification or restoration failed')
        summary = host['summary']
        if not expected['sample_ms']:
            if summary is not None or host['trace']:
                raise ValueError('unexpected TCP monitoring')
            continue
        totals = ('connection_samples', 'cwnd_segments_sum', 'rtt_us_sum',
                  'queued_connection_samples', 'queued_cwnd_segments_sum')
        if (not isinstance(summary, dict) or summary['samples'] < 1
                or not 0 <= summary['nonempty_samples'] <= summary['samples']
                or summary['connection_samples'] < summary['nonempty_samples']
                or not 0 <= summary['queued_connection_samples'] <= summary['connection_samples']
                or len(host['trace']) != min(summary['nonempty_samples'], TRACE_LIMIT)
                or set(summary['per_peer']) != {str(i) for i in range(1 if local else nodes - 1)}
                or any(x['samples'] != summary['samples'] for x in summary['per_peer'].values())
                or any(sum(x[k] for x in summary['per_peer'].values()) != summary[k] for k in totals)):
            raise ValueError('inconsistent TCP sample coverage')
        previous = host['start_us'] - 1
        observed = [0] * len(totals)
        for tick in host['trace']:
            if (len(tick) != 1 + len(COLUMNS) or any(type(v) is not int or v < 0 for v in tick)
                    or not previous < tick[0] <= host['end_us'] or tick[1] == 0
                    or not 1 <= tick[2] <= min(tick[1], len(summary['per_peer']))
                    or not tick[3] * tick[1] <= tick[5] <= tick[4] * tick[1]
                    or tick[9] > tick[1] or tick[10] > tick[5]):
                raise ValueError('invalid TCP trace')
            previous = tick[0]
            for i, field in enumerate((1, 5, 7, 9, 10)):
                observed[i] += tick[field]
        for key, value in zip(totals, observed):
            if value > summary[key] or (summary['nonempty_samples'] <= TRACE_LIMIT and value != summary[key]):
                raise ValueError('TCP trace differs from socket totals')


def metrics(report):
    values = {h['effective'] for h in report['hosts']}
    rows = [h['summary'] for h in report['hosts'] if h['summary'] is not None]
    data = dict(tcp_retain_after_idle=(values == {0}) if len(values) == 1 else 'mixed',
                tcp_sample_ms=report['policy']['sample_ms'])
    if not rows:
        return data
    count = sum(r['connection_samples'] for r in rows)
    queued = sum(r['queued_connection_samples'] for r in rows)
    data.update(tcp_sampled_hosts=sum(r['connection_samples'] > 0 for r in rows),
                tcp_monitored_hosts=len(rows),
                tcp_trace_omitted_ticks=sum(max(0, r['nonempty_samples'] - TRACE_LIMIT) for r in rows),
                tcp_socket_samples=count,
                tcp_queued_socket_samples=queued,
                tcp_max_host_retrans_out_segments=max(r['retrans_out_segments_peak'] for r in rows) if count else None,
                tcp_cwnd_mean_segments=sum(r['cwnd_segments_sum'] for r in rows) / count if count else None,
                tcp_queued_cwnd_mean_segments=sum(r['queued_cwnd_segments_sum'] for r in rows) / queued if queued else None,
                tcp_srtt_mean_ms=sum(r['rtt_us_sum'] for r in rows) / count / 1000 if count else None,
                tcp_max_host_tx_queue_bytes=max(r['tx_queue_bytes_peak'] for r in rows) if count else None)
    return data

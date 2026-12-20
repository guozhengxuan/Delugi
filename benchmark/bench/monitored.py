"""One-shot, four-region monitored Fabric execution. This is a soft budget.

The supervisor owns the traffic sessions. The worker blocks before opening
peer access until every physical NIC has supplied a valid first sample.
Never use a saved fleet or launch a replacement on interruption.
"""
from __future__ import annotations

from contextlib import ExitStack
from datetime import datetime, timezone
import ipaddress
from math import ceil
import multiprocessing
import os
from pathlib import Path
import signal
import subprocess
import threading
import time

from .config import read
from .instance import InstanceManager
from .remote import Bench
from .traffic_watch import TrafficWatch
import alibaba_deployment as cloud
import campaign_budget


def direct_controller():
    """Resolve the direct IPv4 egress, never an HTTP proxy's allowlist address."""
    values = []
    for service in ('checkip.amazonaws.com', 'api.ipify.org'):
        reply = subprocess.run(['curl', '-q', '-4fsS', '--noproxy', service, '--max-time', '12',
                                'https://' + service], check=True, capture_output=True, text=True)
        values.append(ipaddress.IPv4Address(reply.stdout.strip()))
    if values[0] != values[1] or not values[0].is_global:
        raise ValueError('direct controller IPv4 readings disagree or are private')
    return str(values[0]) + '/32'


def validate(bench, authorization):
    cfg = bench.settings.data
    bed = cfg['testbeds']['4']
    plans = [cloud.validate_plan(read(path)) for path in bed['lease_plans']]
    prior = authorization.get('prior_setup_fen', 0)
    if type(prior) is not int or prior not in (0, 500):
        raise ValueError('invalid prior setup reservation')
    if prior:
        if not authorization.get('replacement_authorization') or not authorization.get('original_start_unix'):
            raise ValueError('replacement requires separate authorization and the original clock')
        campaign_budget.identity(authorization['prior_teardown_sha256'])
    available = 5000 - prior
    if (bench.plan['config']['committees'] != [4] or cfg['keep_alive'] is not False
            or not bed['overlay'] or bed['inventory'] or len(plans) != 4
            or len({p['region'] for p in plans}) != 4
            or authorization['plan_sha256'] != bench.plan['plan_sha256']
            or authorization['budget_fen'] != 5000
            or any(p.get('monitored_budget') != authorization['monitored_budget']
                   or not p.get('monitored_budget')
                   or p['campaign_budget'] != plans[0]['campaign_budget']
                   or p['campaign_budget']['authorization_sha256'] != campaign_budget.digest(authorization)
                   or cloud.reservation_fen(p) != available // 4 for p in plans)):
        raise ValueError('monitored launch requires a bound four-region one-hour budget')
    book = campaign_budget.Ledger(plans[0]['campaign_budget']['path'])
    with book.locked():
        saved = book._load()
        if saved['authorization_sha256'] != campaign_budget.digest(authorization):
            raise ValueError('monitored ledger authorization changed')
        ledger = book.summary(saved)
    if ledger['ceiling_fen'] != available or ledger['available_fen'] != available or ledger['leases']:
        raise ValueError('a fresh single-use budget is required')
    return plans


def _elapsed(start):
    return max(time.monotonic() - start[0], time.time() - start[1])


def check(policy, elapsed, row=None):
    if elapsed >= policy['stop_seconds']:
        raise TimeoutError('monitored deadline')
    if row is not None and row['total_bytes'] >= policy['stop_bytes']:
        raise RuntimeError('monitored traffic stop')


def _worker(settings, params, authorization, start, pulse, metered, teardown, cancel):
    os.setsid()
    bench = Bench(settings, params)
    plans = validate(bench, authorization)
    root = bench.settings.root
    policy = authorization['monitored_budget']

    def live():
        return (multiprocessing.parent_process().is_alive() and not cancel.is_set()
                and 0 <= time.monotonic() - pulse.value < 24
                and _elapsed(start) < policy['stop_seconds'])

    def permitted(plan):
        # The instance manager adds the exact benchmark peer ports.
        return live() and any({k: v for k, v in plan.items() if k != 'peer_port_ranges'}
                              == {k: v for k, v in p.items() if k != 'peer_port_ranges'}
                              for p in plans)

    class WatchedManager(InstanceManager):
        def _acquire(self):
            # The deadline is fleet-wide, including earlier setup time.
            expiry = datetime.fromtimestamp(start[1] + 3600, timezone.utc).strftime('%Y-%m-%dT%H:%M:00Z')
            for path in self.record['leases']:
                entry = read(path)
                if set(entry) != {'plan', 'run_id'}:
                    raise ValueError('monitored testbeds must be new')
                cloud.save(path, dict(entry, expires_at=expiry))
            token = cloud.budget_monitor.set(permitted)
            try:
                return super()._acquire()
            finally:
                cloud.budget_monitor.reset(token)

        def _overlay(self, hosts, leases):
            if len(hosts) != 4 or len(leases) != 4:
                raise ValueError('incomplete monitored fleet')
            cloud.save(root/'meter-hosts.json', [dict(h, region=l.plan['region'])
                                                for h, l in zip(hosts, leases)])
            if not metered.wait(22) or not live():
                raise TimeoutError('no active physical NIC meter')
            super()._overlay(hosts, leases)

        def action(self, action, *, expected_root=None):
            if action == 'destroy':
                teardown.set()
            return super().action(action, expected_root=expected_root)

    def parent_guard():
        while not teardown.wait(0.5):
            if not live():
                os.kill(os.getpid(), signal.SIGINT)
                return

    threading.Thread(target=parent_guard, daemon=True).start()
    bench.manager_factory = WatchedManager
    result = bench.remote('sweep', log_sample_hosts=1)
    cloud.save(root/'outcome.json', result)


def cleanup(settings):
    manager = InstanceManager(settings, 4)
    binding = settings.root/'runs/sweep/fleet-identities/4.json'
    if not binding.exists():
        if manager.pointer.exists() and not manager.load()['closed']:
            raise RuntimeError('missing bound fleet identity, inspect exact lease records')
        return
    expected = Path(read(binding)['directory'])
    for attempt in range(3):
        record = manager.load(expected_root=expected)
        if record['closed'] and all(read(p).get('closed') for p in record['leases']):
            return
        try:
            manager.action('destroy', expected_root=expected)
        except Exception:
            if attempt == 2:
                raise
            time.sleep(3)
    if not all(read(p).get('closed') for p in manager.record['leases']):
        raise RuntimeError('incomplete monitored cleanup')


def supervise(settings, params, authorization, *, on_sample=None):
    """Start exactly one worker, or fail before launch. Never resume or repeat."""
    bench = Bench(settings, params)
    plans = validate(bench, authorization)
    bench.validate()
    root = bench.settings.root
    if root.exists():
        raise FileExistsError(root)
    if {p['controller_cidr'] for p in plans} != {direct_controller()}:
        raise ValueError('SSH /32 does not match direct public IPv4')
    root.mkdir(parents=True, exist_ok=False, mode=0o700)
    ctx = multiprocessing.get_context('spawn')
    now = time.time()
    origin = authorization.get('original_start_unix', now)
    if not 0 <= now - origin < 1200:
        raise ValueError('insufficient time in original one-hour window')
    start = (time.monotonic() - (now - origin), origin)
    pulse = ctx.Value('d', time.monotonic())
    metered, teardown, cancel = ctx.Event(), ctx.Event(), ctx.Event()
    worker = ctx.Process(target=_worker, args=(settings, params, authorization, start,
                                               pulse, metered, teardown, cancel))
    policy = authorization['monitored_budget']
    hourly = sum(p['hourly_quote_cny'] for p in plans)
    watch = None
    cloud.save(root/'start.json', dict(unix=start[1], attempt_unix=now, hourly_cny=hourly, policy=policy))
    worker.start()
    try:
        with ExitStack() as stack:
            while worker.is_alive() and not teardown.is_set():
                pulse.value = time.monotonic()
                elapsed = _elapsed(start)
                check(policy, elapsed)
                if watch is None and (root/'meter-hosts.json').exists():
                    hosts = read(root/'meter-hosts.json')
                    if [h['region'] for h in hosts] != [p['region'] for p in plans]:
                        raise ValueError('monitor placement mismatch')
                    watch = stack.enter_context(TrafficWatch(hosts, bench.settings.data['ssh']['interface'],
                                                             root/'traffic.jsonl'))
                if watch is not None:
                    try:
                        row = watch.poll()
                    except Exception:
                        if teardown.is_set():
                            break
                        raise
                    elapsed = _elapsed(start)
                    check(policy, elapsed, row)
                    status = dict(elapsed_s=round(elapsed, 2), total_bytes=row['total_bytes'],
                                  prior_setup_fen=authorization.get('prior_setup_fen', 0),
                                  traffic_fen=row['traffic_fen'], compute_fen=ceil((elapsed-(now-origin))*hourly/36),
                                  sequence=row['sequence'], unix_ns=row['unix_ns'])
                    cloud.save(root/'spend.json', status)
                    if on_sample:
                        on_sample(root, status)
                    metered.set()
                teardown.wait(0.8)
            # The worker's independent deadline may have initiated teardown
            # between polls. Keep that event in the budget record too.
            check(policy, _elapsed(start))
        worker.join(300)
    except BaseException as exc:
        cancel.set()
        cloud.save(root/'stop.json', dict(at=time.time(), reason=type(exc).__name__,
                                         elapsed_s=_elapsed(start)))
        teardown.wait(3)
        if teardown.is_set():
            worker.join(300)
        raise
    finally:
        if worker.is_alive():
            try:
                # Signal the dedicated worker session only, including SSH children.
                if os.getpgid(worker.pid) == worker.pid:
                    os.killpg(worker.pid, signal.SIGKILL)
                else:
                    worker.kill()
            except ProcessLookupError:
                pass
        worker.join()
        cleanup(bench.settings)
        cloud.save(root/'end.json', dict(unix=time.time(), elapsed_s=_elapsed(start),
                                        worker_exit=worker.exitcode))
    if worker.exitcode or not (root/'outcome.json').exists():
        raise RuntimeError('worker exited without a campaign result')
    return read(root/'outcome.json')

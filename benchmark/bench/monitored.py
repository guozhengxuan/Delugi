"""One-shot monitored Fabric execution. This is a soft budget.

The supervisor owns the traffic sessions. The worker blocks before opening
peer access until every physical NIC has supplied a valid first sample.
Never use a saved fleet or launch a replacement on interruption.
"""
from __future__ import annotations

from contextlib import ExitStack
from datetime import datetime, timezone
from decimal import Decimal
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
import aliyun_policy

# Concurrent regions must all authenticate and join the NIC meter. The total
# campaign clock starts before launch and never resets at this gate.
SETUP_LIMIT_S = 900
# Two seconds normally, plus one bounded wait for a single region
# of outstanding replies. Leave room for the poll interval, receipt fsync and monitor callback.
SINGLE_LATE_S = 2
ACTIVE_GAP_S = 5
# Avoid losing an in-flight create response. During acquisition no peer
# traffic is enabled, and the worker checks liveness before each allocation.
PROVISION_CANCEL_GRACE_S = 45
ACTIVE_CANCEL_GRACE_S = 8


def _heartbeat_limits(nodes, enrolled, joining):
    """Read timeout and maximum gap in seconds for the pooled Aliyun meter."""
    if joining:
        return 2, 17  # TrafficWatch uses its 15 s startup timeout for this poll.
    if nodes == 31 and 0 < enrolled < nodes:
        # Peer traffic is blocked. Allow one delayed reply without
        # retries while leaving room for the next join within its 22 s gate.
        return 5, 6
    return 2, ACTIVE_GAP_S if enrolled == nodes else 2.5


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


def _check_six_trials(config):
    """Restrict the CNY 500 envelope to this one non-repeating workload."""
    schedule = config.get('schedule')
    if ('refinement' in config or not isinstance(schedule, list) or len(schedule) != 6
            or any(not isinstance(s, dict) or set(s) != {'protocol', 'rate'} for s in schedule)):
        raise ValueError('six-trial monitor requires six explicit protocol/rate cells')
    first = {'raptr', 'simpleit-mempool', 'autobahn', 'commit-moonshot'}
    last = {'simpleit-mempool', 'commit-moonshot'}
    cells = [(s['protocol'], s['rate']) for s in schedule]
    if (set(cells[:4]) != {(p, 35_000) for p in first}
            or set(cells[4:]) != {(p, 50_000) for p in last}
            or config.get('host_vcpus') != 8 or config.get('repeats') != 1
            or config.get('fault_cases') != [] or config.get('useful_transaction_bytes') != 25
            or config.get('duration') != dict(warmup_s=15, measure_s=30, drain_s=5)
            or config.get('network') != dict(added_one_way_delay_ms=0, validator_egress_mbps=1000)):
        raise ValueError('six-trial monitor requires the selected 35k then 50k healthy workload')


def validate(bench, authorization):
    cfg = bench.settings.data
    committees = bench.plan['config']['committees']
    if len(committees) != 1 or committees[0] not in (4, *cloud.POOLED_LAYOUTS):
        raise ValueError('a single monitored committee of 4, 31 or 50 is required')
    nodes = committees[0]
    bed = cfg['testbeds'][str(nodes)]
    plans = [cloud.validate_plan(read(path)) for path in bed['lease_plans']]
    if nodes == 4 and bench.plan['config'].get('refinement', {}).get('scope') == 'protocol':
        raise ValueError('monitored protocol refinement needs the 31-host meter')
    limits = authorization.get('monitored_budget')
    custom = aliyun_policy.valid(limits, nodes)
    if custom:
        guard = cfg.get('timeouts', {}).get('minimum_remaining_s')
        opening = authorization.get('prior_setup_fen', 0)
        aliyun_policy.check_fleet(bench.plan, authorization, plans, guard,
                                  FleetCost(plans, opening).status(0)['estimated_fen'])
        if 'refinement' in bench.plan['config']:
            import refinement_budget
            refinement_budget.policy(bench.plan, guard, limits)
        vcpus = bench.plan['config'].get('host_vcpus', 4)
        sku = 'ecs.g9i.2xlarge' if vcpus == 8 else 'ecs.g9i.xlarge'
        if (vcpus not in (4, 8) or len(plans) != 5
                or {p['region'] for p in plans} != set(cloud.REGIONAL_TRAFFIC_CNY)
                or tuple(sorted(p['maximum_instances'] for p in plans)) != cloud.POOLED_LAYOUTS[nodes]
                or (bed.get('overlay') or {}).get('nodes') != nodes
                or bed['network_mode'] != 'observed-wan-v1'
                or any(p.get('instance_type') != sku for p in plans)
                or cfg['resources'] != dict(cpus=list(range(vcpus)), memory_bytes=vcpus * 4 * 2**30)
                or sum(map(cloud.reservation_fen, plans)) != limits['budget_fen']):
            raise ValueError('supervised budget requires five balanced regions and the approved host profile')
        ceiling = limits['budget_fen']
    elif nodes in cloud.POOLED_LAYOUTS:
        policy = authorization.get('monitored_budget')
        if not cloud.pooled_policy(policy, nodes):
            raise ValueError('invalid pooled monitored budget for this committee')
        if 'refinement' in bench.plan['config']:
            import refinement_budget
            # The original 50-host policy admits shared groups only. The
            # longer 31-host policy prices one protocol and its repeats.
            if nodes == 31 and policy != cloud.N31_EXTENDED_POLICY:
                raise ValueError('31-host refinement requires the extended monitored budget')
            refinement_budget.policy(bench.plan, cfg.get('timeouts', {}).get('minimum_remaining_s', 0))
        six = policy == cloud.N31_SIX_POLICY
        extended_ceiling = policy == cloud.N31_MISSING_SIX_POLICY
        if six:
            _check_six_trials(bench.plan['config'])
        if extended_ceiling:
            # Recompute from the actual ordered trials and profile configuration.
            # A copied label alone cannot authorize another schedule.
            import aliyun_reconcile
            payload = {k:v for k,v in bench.plan.items() if k != 'plan_sha256'}
            workload = campaign_budget.digest(payload)
            if (bench.plan.get('plan_sha256') != workload
                    or workload not in (cloud.N31_MISSING_SIX_PLAN_SHA256, aliyun_reconcile.PAIR_PLAN_SHA256)):
                raise ValueError('CNY 600 monitor requires the exact reviewed workload')
        if policy == cloud.N31_EXTENDED_POLICY or six or extended_ceiling:
            guard = cfg.get('timeouts', {}).get('minimum_remaining_s')
            if type(guard) is not int or guard < 600:
                raise ValueError('55-minute monitor requires a lease guard of at least 600 seconds')
        fields = {'budget_fen', 'plan_sha256', 'monitored_budget'}
        if nodes == 31 and 'schedule' in bench.plan['config']:
            # The scheduled continuation replaces a prior meter with posted
            # charges. Bind both the evidence and the exact upward-rounded carry.
            import aliyun_reconcile
            if not (policy == cloud.N31_EXTENDED_POLICY or six or extended_ceiling) or 'reconciliation' not in authorization:
                raise ValueError('scheduled 31-host continuation requires a 55-minute policy and reconciliation')
            fields.add('reconciliation')
            record = aliyun_reconcile.verify(authorization['reconciliation'])
            if extended_ceiling:
                if workload == aliyun_reconcile.PAIR_PLAN_SHA256:
                    aliyun_reconcile.check_pair_opening(record)
                else:
                    aliyun_reconcile.check_missing_six_opening(record)
            if (authorization.get('prior_setup_fen') != record['opening_fen']
                    or authorization.get('prior_teardown_sha256') != record['prior_teardown_sha256']):
                raise ValueError('reconciliation amount or prior cleanup differs from authorization')
        if 'prior_setup_fen' in authorization:
            fields.update(('prior_setup_fen', 'prior_teardown_sha256', 'replacement_authorization'))
            amount = campaign_budget.money(authorization['prior_setup_fen'])
            campaign_budget.identity(authorization.get('prior_teardown_sha256'))
            if (authorization.get('replacement_authorization') is not True or amount <= 0
                    or FleetCost(plans, amount).status(0)['estimated_fen'] >= policy['stop_fen']):
                raise ValueError('replacement requires explicit authorization and remaining setup budget')
        vcpus = bench.plan['config'].get('host_vcpus', 4)
        sku = 'ecs.g9i.2xlarge' if vcpus == 8 else 'ecs.g9i.xlarge'
        if (set(authorization) != fields
                or len(plans) != 5 or {p['region'] for p in plans} != set(cloud.REGIONAL_TRAFFIC_CNY)
                or tuple(sorted(p['maximum_instances'] for p in plans)) != cloud.POOLED_LAYOUTS[nodes]
                or (bed.get('overlay') or {}).get('nodes') != nodes
                or bed['network_mode'] != 'observed-wan-v1'
                or any(p.get('instance_type') != sku for p in plans)
                or cfg['resources'] != dict(cpus=list(range(vcpus)), memory_bytes=vcpus * 4 * 2**30)):
            raise ValueError(f'{nodes}-host monitor requires five balanced regions and a single authorization')
        # Only the verified opening amount carries over from the old ledger.
        # The new authorization and its five reservations set today's ceiling.
        ceiling = cloud.N31_SIX_CEILING_FEN if six else cloud.N50_CEILING_FEN
        if extended_ceiling:
            ceiling = cloud.N31_MISSING_SIX_CEILING_FEN
    else:
        if len(plans) != 4 or len({p['region'] for p in plans}) != 4:
            raise ValueError('four distinct monitored regions required')
        ceiling = 5000
    # The pooled ledger holds five fixed shares. Its live meter includes
    # the prior setup cost. The four-host ledger itself is reduced instead.
    prior = authorization.get('prior_setup_fen', 0) if nodes == 4 else 0
    if type(prior) is not int or prior not in (0, 500):
        raise ValueError('invalid prior setup reservation')
    if prior:
        if not authorization.get('replacement_authorization') or not authorization.get('original_start_unix'):
            raise ValueError('replacement requires separate authorization and the original clock')
        campaign_budget.identity(authorization['prior_teardown_sha256'])
    available = ceiling - prior
    if (cfg['keep_alive'] is not False or not bed['overlay'] or bed['inventory']
            or authorization['plan_sha256'] != bench.plan['plan_sha256']
            or type(authorization['budget_fen']) is not int or authorization['budget_fen'] != ceiling
            or any(p.get('monitored_budget') != authorization['monitored_budget']
                   or not p.get('monitored_budget')
                   or (nodes == 4 and p['maximum_instances'] != 1)
                   or p['campaign_budget'] != plans[0]['campaign_budget']
                   or p['campaign_budget']['authorization_sha256'] != campaign_budget.digest(authorization)
                   or (not custom and cloud.reservation_fen(p) != available // len(plans)) for p in plans)):
        raise ValueError('monitored launch requires a bound one-hour fleet budget')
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
    if row is not None and 'stop_fen' in policy:
        if row['estimated_fen'] >= policy['stop_fen']:
            raise RuntimeError('monitored combined cost stop')
    elif row is not None and row['total_bytes'] >= policy['stop_bytes']:
        raise RuntimeError('monitored traffic stop')


class FleetCost:
    """Conservative metering, without assuming balanced links or package pairs.

    Sum of per-host, per-interval maxima bounds the larger direction in each
    package-hour. Charge both directions on first contact and around a UTC
    hour boundary. Keep private traffic in the estimate. A NIC reading can't
    safely distinguish VPC bytes from public bytes. Round only cumulative
    charges, never each heartbeat.
    """
    def __init__(self, plans, prior_setup_fen=0):
        self.prior = campaign_budget.money(prior_setup_fen)
        self.plans = plans
        self.regions = [p['region'] for p in plans for _ in range(p['maximum_instances'])]
        self.charged = {r: 0 for r in self.regions}
        self.last = None

    def check_join(self, hosts, selected):
        """Accept exactly one whole region, in any order, without replacing a session."""
        joining = selected[len(hosts):]
        if not joining or selected[:len(hosts)] != hosts:
            raise ValueError('monitor placement mismatch')
        region = joining[0]['region']
        expected = [i for i, r in enumerate(self.regions) if r == region]
        if (any(h['region'] == region for h in hosts)
                or any(h['region'] != region or type(h['replica']) is not int for h in joining)
                or [h['replica'] for h in joining] != expected):
            raise ValueError('monitor placement mismatch')

    def record(self, row, host_count, *, enrolled=None):
        previous = self.last['hosts'] if self.last else []
        if (not 0 < host_count <= len(self.regions) or host_count < len(previous)
                or len(row['hosts']) != host_count
                or row['sequence'] != (self.last['sequence'] + 1 if self.last else 1)):
            raise RuntimeError('incomplete fleet telemetry')
        hour = 3600 * 10**9
        same_hour = (self.last and
                     (self.last['unix_ns'] - self.last['monotonic_ns'] + self.last['started_ns']) // hour
                     == row['unix_ns'] // hour)
        charged = self.charged.copy()
        seen = set()
        for i, h in enumerate(row['hosts']):
            old = previous[i] if i < len(previous) else None
            replica = h['replica']
            if (type(replica) is not int or not 0 <= replica < len(self.regions)
                    or replica in seen or h['region'] != self.regions[replica]
                    or (old and old['replica'] != replica)
                    or (enrolled is not None and enrolled[i]['replica'] != replica)):
                raise RuntimeError('traffic sample placement mismatch')
            seen.add(replica)
            rx = h['rx_bytes'] - (old['rx_bytes'] if old else 0)
            tx = h['tx_bytes'] - (old['tx_bytes'] if old else 0)
            if min(rx, tx) < 0:
                raise RuntimeError('traffic counter discontinuity')
            charged[h['region']] += max(rx, tx) if same_hour and old else rx + tx
        self.charged = charged
        self.last = row

    def status(self, elapsed):
        # Budget every host from controller launch, including setup.
        # Allow at least two minutes.
        seconds = max(120, ceil(elapsed))
        compute = sum(ceil(Decimal(str(p['hourly_quote_cny'])) * p['maximum_instances'] * seconds / 36)
                      for p in self.plans)
        traffic = sum(ceil(Decimal(str(p['shared_bandwidth']['cny_per_gb'])) * self.charged[p['region']]
                           / 10_000_000) for p in self.plans)
        row = self.last
        return dict(elapsed_s=round(elapsed, 2), elapsed_ms=ceil(elapsed * 1000),
                    poll_started_ns=row['started_ns'] if row else None,
                    compute_fen=compute, traffic_fen=traffic,
                    estimated_fen=self.prior + compute + traffic, prior_setup_fen=self.prior, includes_private=True,
                    traffic_model='regional-host-direction-max-per-interval',
                    estimated_bytes_by_region=self.charged.copy(),
                    total_bytes=row['total_bytes'] if row else None, metered_hosts=len(row['hosts']) if row else 0,
                    delayed_replica=row.get('delayed_replica') if row else None,
                    delayed_region=row.get('delayed_region') if row else None,
                    delayed_replicas=row.get('delayed_replicas') if row else None,
                    sequence=row['sequence'] if row else 0, unix_ns=row['unix_ns'] if row else None)


def _delayed(status):
    return status.get('delayed_replica') is not None or bool(status.get('delayed_replicas'))


def refinement_sample(root, live, prior_setup_fen=0, nodes=50, limits=None):
    """Wait for a complete poll started after this trial boundary, including SSH traffic."""
    if nodes not in (31, 50):
        raise ValueError('unsupported refinement monitor size')
    if limits is not None and not aliyun_policy.valid(limits, nodes):
        raise ValueError('invalid trial meter limits')
    policy = limits or (cloud.N31_EXTENDED_POLICY if nodes == 31 else cloud.N50_POLICY)
    requested = time.monotonic_ns()
    # The in-flight poll may have started before this boundary. A recovered
    # reading is charged immediately but cannot admit a trial. Wait for a
    # timely refresh, still subject to the worker's independent pulse guard.
    deadline = requested + int(2 * ACTIVE_GAP_S * 1e9)
    while live() and time.monotonic_ns() < deadline:
        status = read(root/'spend.json')
        started = status['poll_started_ns']
        if (status['metered_hosts'] != nodes or status['includes_private'] is not True
                or type(started) is not int or started > time.monotonic_ns()
                or status['prior_setup_fen'] != prior_setup_fen
                or status['estimated_fen'] != prior_setup_fen + status['compute_fen'] + status['traffic_fen']):
            raise RuntimeError(f'invalid {nodes}-host refinement meter')
        if started >= requested and not _delayed(status):
            check(policy, status['elapsed_ms'] / 1000, status)
            return {key: status[key] for key in ('sequence', 'elapsed_ms', 'estimated_fen')}
        time.sleep(.04)
    raise TimeoutError(f'no fresh {nodes}-host refinement sample')


def _binding(bench, plans):
    return campaign_budget.digest(dict(settings=bench.settings.data, plans=plans,
                                       verifiers=getattr(bench, 'offline_verifiers', None)))


def _worker(settings, params, authorization, start, pulse, metered, teardown, cancel, expected):
    os.setsid()
    bench = Bench(settings, params)
    bench.post_release = True
    plans = validate(bench, authorization)
    bench.validate()
    if _binding(bench, plans) != expected:
        raise ValueError('monitored settings or regional lease changed before launch')
    root = bench.settings.root
    policy = authorization['monitored_budget']
    nodes = bench.plan['config']['committees'][0]
    ready = threading.Event()

    def live():
        active = ready.is_set()
        ttl = ACTIVE_GAP_S if nodes in cloud.POOLED_LAYOUTS and active else 24
        limit = policy['stop_seconds']
        if nodes in cloud.POOLED_LAYOUTS and not active:
            limit = min(SETUP_LIMIT_S, limit)
        return (multiprocessing.parent_process().is_alive() and not cancel.is_set()
                and 0 <= time.monotonic() - pulse.value < ttl and _elapsed(start) < limit)

    def permitted(plan):
        # The instance manager adds the exact benchmark peer ports.
        return live() and any({k: v for k, v in plan.items() if k != 'peer_port_ranges'}
                              == {k: v for k, v in p.items() if k != 'peer_port_ranges'}
                              for p in plans)

    class WatchedManager(InstanceManager):
        def require_live(self):
            if not live():
                raise TimeoutError('inactive spending monitor before dispatch')

        def _acquire(self):
            # The deadline is fleet-wide, including earlier setup time.
            self.sampled = []
            expiry = datetime.fromtimestamp(start[1] + 3600, timezone.utc).strftime('%Y-%m-%dT%H:%M:00Z')
            if len(self.record['leases']) != len(plans):
                raise ValueError('wrong monitored lease count')
            for path, plan in zip(self.record['leases'], plans):
                entry = read(path)
                if (set(entry) != {'plan', 'run_id'} or not permitted(entry['plan'])
                        or entry['plan']['region'] != plan['region']):
                    raise ValueError('monitored testbeds must be new')
                cloud.save(path, dict(entry, expires_at=expiry))
            token = cloud.budget_monitor.set(permitted)
            try:
                return super()._acquire()
            finally:
                cloud.budget_monitor.reset(token)

        def _sample(self, hosts):
            if not live():
                raise TimeoutError('expired meter before enrollment')
            metered.clear()
            cloud.save(root/'meter-hosts.json', hosts)
            deadline = time.monotonic() + 22
            while live():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                if metered.wait(min(.1, remaining)):
                    if live():
                        return
                    break
            raise TimeoutError('no active physical NIC meter')

        def _authenticated_region(self, instances, known, offset):
            if nodes in cloud.POOLED_LAYOUTS:
                if not live():
                    raise TimeoutError('expired meter during regional authentication')
                regional = self._hosts(instances, known, offset)
                self.sampled.extend(regional)
                self._sample(self.sampled)
                if len(self.sampled) == nodes:
                    ready.set()
                return regional

        def _overlay(self, hosts, leases, *, prepared=None):
            if len(hosts) != nodes or len(leases) != len(plans):
                raise ValueError('incomplete monitored fleet')
            if nodes in cloud.POOLED_LAYOUTS:
                # The final inventory references the combined pinned file.
                if [dict(h, known_hosts_file=None) for h in hosts] != [
                        dict(h, known_hosts_file=None) for h in sorted(self.sampled, key=lambda h: h['replica'])]:
                    raise ValueError('meter and overlay inventories differ')
            else:
                self._sample(hosts)
            ready.set()
            if not live():
                raise TimeoutError('expired meter before overlay access')
            super()._overlay(hosts, leases, prepared=prepared)

        def action(self, action, *, expected_root=None):
            if action == 'destroy':
                teardown.set()
            return super().action(action, expected_root=expected_root)

    def parent_guard():
        while not teardown.wait(0.1 if nodes in cloud.POOLED_LAYOUTS else 0.5):
            if not live():
                # Do not interrupt an in-flight creation RPC mid-response.
                # Cancel makes subsequent permission checks fail immediately.
                cancel.set()
                if nodes in cloud.POOLED_LAYOUTS and not ready.is_set() and teardown.wait(PROVISION_CANCEL_GRACE_S):
                    return
                os.kill(os.getpid(), signal.SIGINT)
                return

    threading.Thread(target=parent_guard, daemon=True).start()
    bench.manager_factory = WatchedManager
    if aliyun_policy.valid(policy, nodes):
        previous = None

        def fresh():
            nonlocal previous
            import refinement_budget
            row = refinement_sample(root, live, authorization['prior_setup_fen'], nodes, policy)
            previous = refinement_budget.sample(row, previous)
            return previous

        def admit(row, remaining_s):
            before = time.monotonic()
            reading = fresh()
            return aliyun_policy.admission(authorization, reading, max(0, remaining_s-(time.monotonic()-before)))

        admit.binding = aliyun_policy.binding(authorization)
        bench.trial_admission = admit
        if 'refinement' in bench.plan['config']:
            bench.refinement_meter = fresh
    elif nodes in cloud.POOLED_LAYOUTS and 'refinement' in bench.plan['config']:
        bench.refinement_meter = lambda: refinement_sample(
            root, live, authorization.get('prior_setup_fen', 0), nodes)
    result = bench.remote('sweep', log_sample_hosts=1)
    cloud.save(root/'outcome.json', result)


def cleanup(settings, nodes=4):
    manager = InstanceManager(settings, nodes)
    binding = settings.root/f'runs/sweep/fleet-identities/{nodes}.json'
    if not binding.exists():
        if manager.pointer.exists() and not manager.load()['closed']:
            raise RuntimeError('missing bound fleet identity, inspect exact lease records')
        return
    expected = Path(read(binding)['directory'])
    leases = [str(expected / f'lease-{i}.json') for i in range(len(manager.selected['lease_plans']))]

    def confirmed(record):
        if record['closed'] is not True:
            return False
        if not leases or record['leases'] != leases:
            raise RuntimeError('closed fleet does not cover the expected regional leases')
        manager._check_lease_paths()
        return all(not Path(p).is_symlink() and read(p).get('closed') is True for p in leases)

    for attempt in range(3):
        record = manager.load(expected_root=expected)
        if confirmed(record):
            return True
        try:
            manager.action('destroy', expected_root=expected)
        except Exception:
            if attempt == 2:
                raise
            time.sleep(3)
    record = manager.load(expected_root=expected)
    if not confirmed(record):
        raise RuntimeError('incomplete monitored cleanup')
    return True


def finalize_interrupted(root):
    """Seal a torn worker state after join. Never re-dispatch or promote partial evidence."""
    import campaign_execute as execution
    directory = Path(root) / 'runs' / 'sweep'
    path = directory / 'state.json'
    if not path.exists():
        return  # Cancellation before sweep initialization.
    state = execution.read(path)
    active = state.get('active_trial')
    if state['status'] != 'running' and active is None:
        return
    plan = execution.read(directory / 'plan.json')
    reason = 'monitor observed incomplete sweep after worker exit'
    if active is not None and not any(r['trial_id'] == active['trial_id'] for r in state['rows']):
        state['rows'].append({**active, 'status': 'interrupted', 'error': reason})
    execution.retain_unrun(state, plan)
    state.update(status='interrupted', active_trial=None)
    state.setdefault('error', reason)
    execution.aliyun_bench.save(path, state)
    execution.table(state['rows'], directory / 'results.csv')
    return state


def supervise(settings, params, authorization, *, on_sample=None):
    """Start exactly one worker, or fail before launch. Never resume or repeat."""
    bench = Bench(settings, params)
    bench.post_release = True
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
                                               pulse, metered, teardown, cancel, _binding(bench, plans)))
    policy = authorization['monitored_budget']
    nodes = bench.plan['config']['committees'][0]
    cost = FleetCost(plans, authorization.get('prior_setup_fen', 0)) if nodes in cloud.POOLED_LAYOUTS else None
    hourly = sum(p['hourly_quote_cny'] * p['maximum_instances'] for p in plans)
    watch = None
    hosts = []
    setup_complete = False
    cloud.save(root/'start.json', dict(unix=start[1], attempt_unix=now, hourly_cny=hourly, policy=policy,
                                       prior_setup_fen=authorization.get('prior_setup_fen', 0),
                                       **({'reconciliation_sha256':authorization['reconciliation']['sha256']}
                                          if 'reconciliation' in authorization else {}),
                                       **({'authorization_sha256': campaign_budget.digest(authorization),
                                           'plan_sha256': authorization['plan_sha256']}
                                          if aliyun_policy.valid(policy, nodes) else {}),
                                       budget_fen=authorization['budget_fen'], nodes=nodes))
    stop_error = None
    worker.start()
    try:
        with ExitStack() as stack:
            while worker.is_alive() and not teardown.is_set():
                elapsed = _elapsed(start)
                check(policy, elapsed, cost.status(elapsed) if cost else None)
                if cost and not setup_complete and elapsed >= SETUP_LIMIT_S:
                    raise TimeoutError('monitored setup deadline')
                joining = False
                if len(hosts) < nodes and (root/'meter-hosts.json').exists():
                    selected = read(root/'meter-hosts.json')
                    if selected != hosts:
                        if cost:
                            cost.check_join(hosts, selected)
                        elif (hosts or len(selected) != nodes
                              or [h['region'] for h in selected] != [p['region'] for p in plans]):
                            raise ValueError('monitor placement mismatch')
                        if watch is None:
                            watch = stack.enter_context(TrafficWatch(
                                selected, bench.settings.data['ssh']['interface'], root/'traffic.jsonl',
                                replica_regions=cost.regions if cost else None))
                        else:
                            watch.extend(selected)
                        hosts = selected
                        joining = True
                if watch is not None:
                    if cost:
                        # New SSH handshakes run only during setup. Installers
                        # may operate on already metered hosts, peers are blocked.
                        watch.timeout_s, watch.max_gap_s = _heartbeat_limits(nodes, len(hosts), joining)
                        remaining = policy['stop_seconds'] - elapsed
                        watch.single_late_s = (SINGLE_LATE_S if setup_complete and remaining > ACTIVE_GAP_S
                                               else 0)
                    try:
                        row = watch.poll()
                    except Exception:
                        if teardown.is_set():
                            break
                        raise
                    elapsed = _elapsed(start)
                    if cost:
                        cost.record(row, len(hosts), enrolled=hosts)
                    else:
                        check(policy, elapsed, row)
                        status = dict(elapsed_s=round(elapsed, 2), total_bytes=row['total_bytes'],
                                      prior_setup_fen=authorization.get('prior_setup_fen', 0),
                                      traffic_fen=row['traffic_fen'], compute_fen=ceil((elapsed-(now-origin))*hourly/36),
                                      sequence=row['sequence'], unix_ns=row['unix_ns'])
                if cost:
                    status = cost.status(elapsed)
                if watch or cost:
                    cloud.save(root/'spend.json', status)
                    if cost:
                        check(policy, elapsed, status)
                        if joining and elapsed >= SETUP_LIMIT_S:
                            raise TimeoutError('monitored setup deadline')
                    if on_sample:
                        on_sample(root, status)
                pulse.value = time.monotonic()
                if joining:
                    metered.set()
                    setup_complete = len(hosts) == nodes
                # Refresh all counters immediately after a delayed response.
                # No pulse or progress has been granted for a partial poll.
                if not (cost and _delayed(status)):
                    teardown.wait(0.25 if cost else 0.8)
            # The worker's independent deadline may have initiated teardown
            # between polls. Keep that event in the budget record too.
            elapsed = _elapsed(start)
            check(policy, elapsed)
            if cost and not setup_complete and elapsed >= SETUP_LIMIT_S:
                raise TimeoutError('monitored setup deadline')
        worker.join(300)
    except BaseException as exc:
        cancel.set()
        stop = dict(at=time.time(), reason=type(exc).__name__, elapsed_s=_elapsed(start))
        detail = getattr(watch, 'timeout_detail', None)
        if isinstance(exc, TimeoutError) and isinstance(detail, dict):
            stop['heartbeat'] = detail
        if cost:
            stop['estimate'] = cost.status(stop['elapsed_s'])
            if stop['estimate']['estimated_fen'] >= policy['stop_fen']:
                stop['limit'] = 'stop_fen'
            elif stop['elapsed_s'] >= policy['stop_seconds']:
                stop['limit'] = 'stop_seconds'
            elif not setup_complete and stop['elapsed_s'] >= SETUP_LIMIT_S:
                stop['limit'] = 'setup'
        cloud.save(root/'stop.json', stop)
        # The guard has already revoked trial and acquisition permissions.
        # Give the worker time to record cancelled work before killing its group.
        grace = PROVISION_CANCEL_GRACE_S if cost and not setup_complete else ACTIVE_CANCEL_GRACE_S
        teardown.wait(grace)
        if teardown.is_set():
            worker.join(300)
        stop_error = exc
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
        try:
            finalize_interrupted(root)
        finally:
            # A local disk or state-replay failure cannot bypass owned cleanup.
            if cost:
                closed = cleanup(bench.settings, nodes=nodes)
            else:
                closed = cleanup(bench.settings)
            end = dict(unix=time.time(), elapsed_s=_elapsed(start), worker_exit=worker.exitcode,
                       confirmed_release=closed is True)
            if cost:
                end.update(estimate_through_last_sample=cost.status(end['elapsed_s']),
                           cleanup_traffic_unobserved=True)
            cloud.save(root/'end.json', end)
    # Run outside both the metered interval and the stop exception handler.
    # A verifier must not inherit a live exception when checking isolation.
    output = root/'runs'/'sweep'
    if closed is True and getattr(bench, 'offline_verifiers', None) and (output/'state.json').exists():
        import offline_campaign
        state = offline_campaign.finish(output, bench.plan, bench.offline_verifiers, released=closed)
        cloud.save(root/'outcome.json', bench.outcome(state, output))
    if stop_error is not None:
        raise stop_error
    if worker.exitcode or not (root/'outcome.json').exists():
        raise RuntimeError('worker exited without a campaign result')
    return read(root/'outcome.json')

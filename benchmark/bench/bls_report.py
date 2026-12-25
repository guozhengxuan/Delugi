"""Paired CPU diagnostics from LogParser's verified rows and pooled role histograms.

Wall spans can overlap or nest. Capture can include warmup and drain. Never
divide operation counts by the input window or add spans into a CPU total.
"""
from pathlib import Path

from .role_plot import METRICS
from sweep_results import SUCCESS, _csv


PAIR = ('protocol', 'nodes', 'case', 'rate', 'repeat', 'phase')
CONTROLS = ('duration_s', 'warmup_s', 'host_vcpus', 'build_binding_sha256', 'profile_sha256',
            'useful_transaction_bytes', 'signature_mode', 'threshold_lanes_only',
            'use_fast_path', 'tcp_window', 'scheduled', 'cpu_topology_sha256')
COHORT = ('cpu_min_samples', 'supervised_cpu_seconds', 'largest_child_peak_rss_bytes',
          'actual_offered', 'admitted', 'admission_tps', 'unadmitted', 'goodput_tps',
          'measurement_completion_count', 'completed', 'admitted_unfinished', 'completion_fraction',
          'admitted_completion_fraction', 'actual_offered_tps',
          *(f'admission_{q}_{metric}' for q in ('p50', 'p95', 'p99')
            for metric in ('status', 'ms', 'lower_bound_ms')))


def _capture(row, stage):
    if row['status'] not in SUCCESS:
        return 'trial_' + row['status'], {}
    timing = (stage or {}).get('role_timing') or {}
    status = timing.get('status', 'unavailable')
    if status == 'measured':
        if timing.get('replicas') != row['nodes']:
            status = 'incomplete_replicas'
        elif not timing.get('operations'):
            status = 'no_observations'
    return status, timing


def _labels(protocol, op, observed):
    if not op:
        return dict(operation=None, operation_phase=None, kind=None, outcome=None)
    name = op.removesuffix('_rejected')
    phase, _, action = name.partition('_')
    if protocol == 'simpleit-mempool':
        phase = {'prepare': 'advancement', 'fast': 'selection'}.get(phase, phase)
    if name == 'qs_ack_deferred':
        kind = 'deferred'
    elif name.endswith('_queue') or action in ('vote_dispatch', 'vote_resume', 'vote_permit'):
        kind = 'queue'
    elif action in ('sign', 'verify_share', 'combine', 'verify_certificate') or '_bls_' in name:
        kind = 'bls'
    else:
        kind = 'inclusive_path'
    outcome = 'rejected' if name != op else ('success' if kind == 'bls' else 'observed')
    return dict(operation=op, operation_phase=phase, kind=kind, outcome=outcome if observed else None)


def _compare(arms):
    a, b = arms.get(4), arms.get(8)
    if not a or not b:
        return 'missing_arm'
    if any(r['status'] not in SUCCESS for r in (a, b)):
        return 'unverified_trial'
    if not all(r.get('cpu_topology_sha256') for r in (a, b)):
        return 'missing_cpu_evidence'
    if any(a.get(k) != b.get(k) for k in CONTROLS):
        return 'controls_differ'
    if any(r.get(k) is None for r in (a, b) for k in ('admitted', 'goodput_tps', 'completed', 'scheduled')):
        return 'missing_cohort'
    return 'matched'


def export(rows, stages, output):
    """Export per-operation spans and one transaction comparison per CPU pair."""
    groups = {}
    for r in rows:
        cpu = r.get('trial_vcpus')
        if cpu is None:
            continue
        arms = groups.setdefault(tuple(r.get(k) for k in PAIR), {})
        if type(cpu) is not int or cpu not in (4, 8) or cpu in arms:
            raise ValueError('invalid or duplicate CPU arm')
        arms[cpu] = r
    if not groups:
        return {}

    spans, pairs = [], []
    for key, arms in groups.items():
        pair = dict(zip(PAIR, key), cohort_comparison=_compare(arms),
                    admitted_delta_8_minus_4=None, goodput_delta_tps_8_minus_4=None,
                    goodput_ratio_8_over_4=None)
        captures = {cpu: _capture(r, stages.get(r['trial_id'])) for cpu, r in arms.items()}
        labels = {op for status, t in captures.values() if status == 'measured' for op in t['operations']}
        for cpu in (4, 8):
            r = arms.get(cpu, {})
            status, timing = captures.get(cpu, ('missing_arm', {}))
            pair[f'timing_status_{cpu}'] = status
            for field in ('trial_id', 'status', 'result_sha256', *CONTROLS, *COHORT):
                if field in COHORT and r.get('status') not in SUCCESS:
                    pair[f'{field}_{cpu}'] = None
                else:
                    pair[f'{field}_{cpu}'] = r.get(field)
            if not r:
                continue
            lags = [w['deadline']-w['observed'] for w in timing.get('windows_us', {}).values()]
            identity = {k: r.get(k) for k in (*PAIR, *CONTROLS, 'trial_id', 'trial_vcpus', 'result_sha256')}
            for op in sorted(labels) or ['']:
                stats = timing['operations'].get(op) if status == 'measured' else None
                spans.append(dict(identity, **_labels(r['protocol'], op, bool(stats)),
                                  trial_status=r['status'], scope='whole_capture_inclusive_wall',
                                  timing_status='no_observations' if status == 'measured' and not stats else status,
                                  replicas=timing.get('replicas'), stale_replicas=timing.get('stale_replicas'),
                                  max_snapshot_lag_us=max(lags, default=None),
                                  **{k: (stats or {}).get(k) for k in METRICS}))
        if pair['cohort_comparison'] == 'matched':
            a, b = arms[4], arms[8]
            pair['admitted_delta_8_minus_4'] = b['admitted'] - a['admitted']
            pair['goodput_delta_tps_8_minus_4'] = b['goodput_tps'] - a['goodput_tps']
            if a['goodput_tps'] > 0:
                pair['goodput_ratio_8_over_4'] = b['goodput_tps']/a['goodput_tps']
        pairs.append(pair)

    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    _csv(output/'bls-operations.csv', spans)
    _csv(output/'bls-pairs.csv', pairs)
    return {'bls_operations_csv': str(output/'bls-operations.csv'),
            'bls_pairs_csv': str(output/'bls-pairs.csv')}

"""Offline authorization helpers for one supervised Aliyun campaign.

No SDK, provisioning, approval generation or ledger mutation. All money is
integer CNY fen. A monitor is a soft stop, never an invoice or a hard cap.
"""
from __future__ import annotations

from decimal import Decimal
import hashlib
import json
from math import ceil, isfinite
from pathlib import Path

import campaign_budget as budget


KIND = 'aliyun-supervised-v2'
FIELDS = {'schema', 'nodes', 'budget_fen', 'stop_fen', 'stop_seconds', 'minimum_remaining_s'}
MIN_CLEANUP_FEN = 1500


def policy(nodes, budget_fen, stop_fen, stop_seconds, minimum_remaining_s=600):
    """One-hour provider release. Leave at least five minutes after the time stop."""
    value = dict(schema=2, nodes=nodes, budget_fen=budget.money(budget_fen), stop_fen=budget.money(stop_fen),
                 stop_seconds=stop_seconds, minimum_remaining_s=minimum_remaining_s)
    if not valid(value):
        raise ValueError('invalid supervised Aliyun budget, cleanup reserve, clock or lease guard')
    return value


def valid(value, nodes=None):
    return (isinstance(value, dict) and set(value) == FIELDS and all(type(v) is int for v in value.values())
            and value['schema'] == 2 and value['nodes'] in (31, 50) and nodes in (None, value['nodes'])
            and value['budget_fen'] <= 100_000_000
            and 0 < value['stop_fen'] <= value['budget_fen'] - MIN_CLEANUP_FEN
            and 0 < value['stop_seconds'] <= 3300 and 600 <= value['minimum_remaining_s'] < 3600)


def allocation(limits, region, instance_type):
    """Reserve the exact total, including any remainder fen, in stable region order."""
    import alibaba_deployment as cloud
    if not valid(limits) or region not in cloud.REGIONAL_TRAFFIC_CNY:
        raise ValueError('unsupported supervised policy or region')
    regions = sorted(cloud.REGIONAL_TRAFFIC_CNY)
    share, extra = divmod(limits['budget_fen'], len(regions))
    share += int(regions.index(region) < extra)
    sku = {'ecs.g9i.xlarge': (19, 1.85), 'ecs.g9i.2xlarge': (39, 3.85)}.get(instance_type)
    if not sku or share <= 100 * sku[0]:
        raise ValueError('unsupported SKU or insufficient regional budget for compute and traffic')
    return sku[0], (share - 100 * sku[0]) / 100, sku[1]


def _bound(binding):
    if (not isinstance(binding, dict) or set(binding) != {'path', 'sha256'} or
            not isinstance(binding['path'], str)):
        raise ValueError('prior proof needs an absolute path and SHA256')
    path = Path(binding['path'])
    if (not path.is_absolute() or path.is_symlink() or not path.is_file()
            or path.stat().st_size > budget.MAX_BYTES):
        raise ValueError('missing, linked or oversized prior proof')
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != budget.identity(binding['sha256']):
        raise ValueError('prior proof digest changed')
    return json.loads(data)


def _opening(prior, proof):
    """Carry the previous meter conservatively or replay a posted reconciliation."""
    if prior == 0 and proof is None:
        return
    if not prior or not isinstance(proof, dict):
        raise ValueError('nonzero opening costs require prior proof')
    if set(proof) == {'reconciliation'}:
        import aliyun_reconcile
        verified = aliyun_reconcile.verify(proof['reconciliation'])
        if budget.money(verified['opening_fen']) != prior:
            raise ValueError('opening balance differs from the reconciliation')
        budget.identity(verified['prior_teardown_sha256'])
        return
    if set(proof) != {'meter', 'cleanup'}:
        raise ValueError('expected prior monitor and teardown proof')
    import alibaba_deployment as cloud
    end, cleanup = _bound(proof['meter']), _bound(proof['cleanup'])
    if Path(proof['meter']['path']).resolve() != (
            Path(proof['cleanup']['path']).resolve().parent/'state/monitored-run/end.json'):
        raise ValueError('prior meter and teardown must be from one attempt')
    rows = cleanup.get('regions', [])
    if (cleanup.get('ok') is not True or len(rows) != 5
            or {r['region'] for r in rows} != set(cloud.REGIONAL_TRAFFIC_CNY)
            or any(r.get('closed') is not True or r.get('remaining') != {} or r.get('ok') is not True
                   or r.get('additional_since_preflight') != {}
                   or type(r.get('instances')) is not int or r['instances'] < 0
                   or r.get('disks') != r['instances'] or r.get('disks_all_id_checked') is not True
                   for r in rows)):
        raise ValueError('prior fleet has not been independently released')
    meter = end['estimate_through_last_sample']
    amount = sum(budget.money(meter[k]) for k in ('prior_setup_fen','compute_fen','traffic_fen'))
    if (not amount or amount != budget.money(meter['estimated_fen']) or prior < amount
            or meter.get('includes_private') is not True):
        raise ValueError('opening balance undercounts the previous monitor')


def authorization(plan, monitored_budget, ledger_path, *, approval_sha256, trial_fen, trial_seconds,
                  prior_setup_fen=0, proof=None):
    """Bind the approved workload, private one-shot ledger, cost assumptions and prior proof.

    trial_fen and trial_seconds are explicit per-cell forecasts including
    preparation and verification. The independent live stop remains mandatory.
    """
    auth = dict(kind=KIND, plan_sha256=plan['plan_sha256'], budget_fen=monitored_budget['budget_fen'],
                monitored_budget=monitored_budget, approval_sha256=approval_sha256,
                ledger_path=str(ledger_path), trial_fen=trial_fen, trial_seconds=trial_seconds,
                prior_setup_fen=prior_setup_fen, proof=proof)
    validate(plan, auth)
    return auth


def validate(plan, auth):
    """Run on both sides of the process boundary before a paid API is reachable."""
    if (not isinstance(auth, dict) or auth.get('kind') != KIND or set(auth) != {
            'kind','plan_sha256','budget_fen','monitored_budget','approval_sha256',
            'ledger_path','trial_fen','trial_seconds','prior_setup_fen','proof'}):
        raise ValueError('expected a complete single-fleet supervised authorization')
    budget.identity(auth['approval_sha256'])
    ledger = auth['ledger_path']
    if not isinstance(ledger, str) or not Path(ledger).is_absolute() or Path(ledger).is_symlink():
        raise ValueError('approval must bind an absolute private ledger path')
    config = plan['config']
    limits = auth['monitored_budget']
    if (not valid(limits) or config['committees'] != [limits['nodes']]
            or budget.money(auth['budget_fen']) != limits['budget_fen']
            or plan['plan_sha256'] != budget.identity(auth['plan_sha256'])
            or plan['plan_sha256'] != budget.digest({k:v for k,v in plan.items() if k != 'plan_sha256'})):
        raise ValueError('changed plan digest or supervised budget')
    duration = config['duration']
    prior = budget.money(auth['prior_setup_fen'])
    if (type(auth['trial_seconds']) is not int
            or not sum(duration[k] for k in ('warmup_s','measure_s','drain_s')) <= auth['trial_seconds']
            < min(limits['stop_seconds'], 3600 - limits['minimum_remaining_s'])
            or not 0 < budget.money(auth['trial_fen']) < limits['stop_fen'] - prior):
        raise ValueError('insufficient time or budget for one projected trial')
    _opening(prior, auth['proof'])


def check_fleet(plan, auth, leases, guard, setup_fen):
    """Enforce the budget for the whole fleet, not just individual regional plans."""
    validate(plan, auth)
    limits = auth['monitored_budget']
    if (type(guard) is not int or guard != limits['minimum_remaining_s']
            or any(p['campaign_budget']['path'] != auth['ledger_path'] for p in leases)
            or any(p['internet_max_bandwidth_out'] != plan['config']['network']['validator_egress_mbps']
                   for p in leases)):
        raise ValueError('lease guard, bandwidth or ledger differs from the authorization')
    compute = sum(ceil(Decimal(str(p['hourly_quote_cny'])) * p['maximum_instances']
                       * auth['trial_seconds'] / 36) for p in leases)
    if auth['trial_fen'] < compute or setup_fen + auth['trial_fen'] >= limits['stop_fen']:
        raise ValueError('projection omits compute or setup and one trial exceed remaining budget')


def admission(auth, sample, remaining_s):
    """Take a fresh all-host reading before each cell. Do not start at the stop."""
    import refinement_budget
    refinement_budget.sample(sample)
    if (type(remaining_s) not in (float,int) or not isfinite(remaining_s) or remaining_s < 0
            or sample['estimated_fen'] < auth['prior_setup_fen']):
        raise ValueError('invalid remaining lease or live meter')
    return _decision(auth, sample, int(remaining_s*1000))


def _decision(auth, sample, lease_ms):
    limits = auth['monitored_budget']
    if type(lease_ms) is not int or lease_ms < 0:
        raise ValueError('invalid lease remaining for trial')
    available_ms = min(limits['stop_seconds']*1000 - sample['elapsed_ms'],
                       lease_ms - limits['minimum_remaining_s']*1000)
    available_fen = limits['stop_fen'] - sample['estimated_fen']
    reason = None
    if auth['trial_fen'] >= available_fen:
        reason = 'insufficient remaining monitored budget for the projected trial'
    elif auth['trial_seconds']*1000 >= available_ms:
        reason = 'insufficient remaining monitor time or lease for the projected trial'
    return dict(sample=sample, lease_ms=lease_ms, projected_fen=auth['trial_fen'], projected_ms=auth['trial_seconds']*1000,
                available_fen=available_fen, available_ms=available_ms, admitted=reason is None, reason=reason)



def binding(auth):
    """Save only the replay inputs and digest, never the private proof paths."""
    return dict(authorization_sha256=budget.digest(auth), **{
        key:auth[key] for key in ('plan_sha256','prior_setup_fen','monitored_budget','trial_fen','trial_seconds')})


def verify_admissions(plan, state):
    """Validate recorded per-cell estimates even for a nonadaptive grid."""
    import refinement_budget
    auth = state.get('identity', {}).get('trial_budget')
    if auth is None:
        if any('admission' in row for row in state['rows']):
            raise ValueError('trial admission without a budget')
        return None
    limits = auth['monitored_budget']
    budget.identity(auth['authorization_sha256'])
    if (not valid(limits) or auth['plan_sha256'] != plan['plan_sha256']
            or plan['config']['committees'] != [limits['nodes']]
            or budget.money(auth['trial_fen']) == 0 or budget.money(auth['prior_setup_fen']) >= limits['stop_fen']
            or type(auth['trial_seconds']) is not int or auth['trial_seconds'] <= 0):
        raise ValueError('invalid supervised trial forecast')
    previous, stopped = None, False
    for row in state['rows']:
        decision = row.get('admission')
        if decision is None:
            if row.get('result') or row['status'] != 'not_run':
                raise ValueError('missing supervised trial admission')
            continue
        reading = refinement_budget.sample(decision['sample'], previous)
        if (stopped or reading['estimated_fen'] < auth['prior_setup_fen']
                or decision != _decision(auth, reading, decision['lease_ms'])):
            raise ValueError('changed supervised trial admission')
        if not decision['admitted']:
            if row['status'] != 'not_run' or row.get('result') or row.get('error') != decision['reason']:
                raise ValueError('execution after refused trial admission')
            stopped = True
        previous = reading
    return limits

"""Admission control for optional shared rates and protocol-specific groups.

The independent supervisor can still interrupt any trial. Never use deferred
CDT credits to increase the spendable balance.
"""
from alibaba_deployment import N31_EXTENDED_POLICY, N50_POLICY
import load_refinement


def policy(plan, minimum_remaining_s, monitored_budget=None):
    if type(minimum_remaining_s) is not int or minimum_remaining_s < 0:
        raise ValueError('invalid minimum lease guard')
    if monitored_budget is not None:
        import aliyun_policy
        cfg = plan['config']
        separate = cfg.get('refinement', {}).get('scope') == 'protocol'
        if (not aliyun_policy.valid(monitored_budget) or cfg['committees'] != [monitored_budget['nodes']]
                or 'refinement' not in cfg or minimum_remaining_s != monitored_budget['minimum_remaining_s']
                or (separate and (cfg['committees'] != [31] or cfg.get('fault_cases')))):
            raise ValueError('adaptive workload does not match supervised policy')
        return dict(monitored_budget,
                    method='protocol-bracketing-max-v1' if separate else 'bracketing-max-v1',
                    margin_percent=10)
    cfg = plan['config']
    if cfg['committees'] == [31] and load_refinement.per_protocol(cfg):
        if minimum_remaining_s < 600 or cfg.get('fault_cases'):
            raise ValueError('31-host refinement requires healthy trials and a 600s lease guard')
        return dict(N31_EXTENDED_POLICY, method='protocol-bracketing-max-v1', margin_percent=10,
                    minimum_remaining_s=minimum_remaining_s)
    if cfg['committees'] != [50] or 'refinement' not in cfg or load_refinement.per_protocol(cfg):
        raise ValueError('refinement meter requires shared 50-host or protocol-specific 31-host trials')
    return dict(N50_POLICY, method='bracketing-max-v1', margin_percent=10,
                minimum_remaining_s=minimum_remaining_s)


def sample(reading, previous=None):
    if (not isinstance(reading, dict)
            or set(reading) != {'sequence', 'estimated_fen', 'elapsed_ms'}
            or any(type(v) is not int or v <= 0 for v in reading.values())
            or (previous and (reading['sequence'] <= previous['sequence']
                              or reading['elapsed_ms'] <= previous['elapsed_ms']
                              or reading['estimated_fen'] < previous['estimated_fen']))):
        raise ValueError('invalid or nonmonotonic refinement meter sample')
    return reading


def key(plan, protocol, rate):
    return f'{protocol}@{rate}' if load_refinement.per_protocol(plan['config']) else str(rate)


def project(plan, rows, rate, reading, lease_ms, limits, protocol=None):
    """Price each protocol from the dearer and slower neighboring coarse trials."""
    if type(lease_ms) is not int or lease_ms < 0:
        raise ValueError('invalid remaining lease for refinement')
    cfg = plan['config']
    rates = cfg['total_honest_input_tps']
    protocols = cfg['protocols']
    separate = load_refinement.per_protocol(cfg)
    if separate:
        if protocol not in protocols:
            raise ValueError('missing protocol in refinement admission')
        protocols = [protocol]
        rates = sorted({t['total_honest_input_tps'] for t in plan['trials']
                        if t['protocol'] == protocol and t['case'] == 'healthy'})
    lo = max(r for r in rates if r < rate)
    hi = min(r for r in rates if r > rate)
    costs = {p: [] for p in protocols}
    previous = None
    for row in rows:
        if row['phase'] != 'coarse':
            continue
        bounds = row['meter']
        before = sample(bounds['before'], previous)
        previous = sample(bounds['after'], before)
        if row['protocol'] not in costs:
            continue
        costs[row['protocol']].append((row['rate'], previous['estimated_fen'] - before['estimated_fen'],
                                      previous['elapsed_ms'] - before['elapsed_ms']))
    sample(reading, previous)
    if separate and any(sum(t[0] == r for t in costs[protocol]) != cfg['repeats'] for r in (lo, hi)):
        raise ValueError('missing neighboring protocol meter readings')
    # Do not spend the estimated cost of later mandatory fault cells on refinement.
    faults = [t['protocol'] for t in plan['trials'] if t['case'] != 'healthy']

    def estimate(column):
        group = sum(max(t[column] for t in trials if t[0] in (lo, hi))
                    for trials in costs.values()) * cfg['repeats']
        reserved = sum(max(t[column] for t in costs[p]) for p in faults)
        return ((group + reserved) * (100 + limits['margin_percent']) + 99) // 100

    fen, ms = estimate(1), estimate(2)
    available_ms = min(limits['stop_seconds'] * 1000 - reading['elapsed_ms'],
                       lease_ms - limits['minimum_remaining_s'] * 1000)
    available_fen = limits['stop_fen'] - reading['estimated_fen']
    reason = None
    if fen >= available_fen:
        reason = 'refinement skipped: insufficient estimated budget for the full rate group'
    elif ms >= available_ms:
        reason = 'refinement skipped: insufficient time for the full rate group'
    return dict(**({'protocol': protocol} if separate else {}),
                rate=rate, bracket=[lo, hi], sample=reading, lease_ms=lease_ms,
                available_fen=available_fen, available_ms=available_ms,
                projected_fen=fen, projected_ms=ms, admitted=reason is None, reason=reason)


def verify(plan, state):
    """Recompute recorded admissions on resume and during offline log analysis."""
    import aliyun_policy
    supervised = aliyun_policy.verify_admissions(plan, state)
    limits = state.get('identity', {}).get('refinement_budget')
    if supervised is not None and 'refinement' in plan['config'] and limits is None:
        raise ValueError('missing supervised refinement policy')
    if limits is None:
        if 'refinement_admissions' in state or any('meter' in r for r in state['rows']):
            raise ValueError('refinement evidence without policy')
        return
    if limits != policy(plan, limits['minimum_remaining_s'], supervised):
        raise ValueError('changed refinement budget policy')
    records = state['refinement_admissions']
    if load_refinement.per_protocol(plan['config']):
        groups = [(g['protocol'], g['rate']) for g in state['refinements'].get('31', {}).get('groups', [])]
    else:
        groups = [(None, rate) for rate in state['refinements'].get(str(plan['config']['committees'][0]), {}).get('rates', [])]
    finished = state['status'].startswith('completed')
    if (not isinstance(records, dict) or set(records) != {key(plan, p, r) for p, r in groups[:len(records)]}
            or (finished and len(records) != len(groups))):
        raise ValueError('unexpected or missing refinement admissions')
    previous = None
    for protocol, rate in groups[:len(records)]:
        entry = records[key(plan, protocol, rate)]
        reading = sample(entry['sample'], previous)
        expected = project(plan, state['rows'], rate, reading, entry['lease_ms'], limits, protocol)
        if expected != entry:
            raise ValueError('changed refinement admission')
        previous = reading
    for row in state['rows']:
        if row['phase'] != 'refined':
            continue
        entry = records.get(key(plan, row['protocol'], row['rate']))
        if not entry or not entry['admitted']:
            if (row['status'] != 'not_run' or row.get('result') or row.get('metrics')
                    or (finished and (not entry or row.get('error') != entry['reason']))):
                raise ValueError('unapproved refinement trial')
        elif finished and row['status'] == 'not_run':
            raise ValueError('incomplete admitted refinement group')

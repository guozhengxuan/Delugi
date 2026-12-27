"""Bounded, deterministic refinement of shared or protocol-specific loads.

Only measurement-window goodput is used. Never select on completed-only
latency or credit the drain. No inference of maximum capacity is made.
"""
import math
import random
from statistics import median

import compact_campaign as contract


def settings(config):
    if 'refinement' not in config:
        return None
    value = config['refinement']
    if (not isinstance(value, dict) or 'max_points' not in value or
            set(value) - {'max_points', 'min_step_tps', 'min_slope_drop', 'scope'}
            or value.get('scope', 'shared') not in ('shared', 'protocol')):
        raise ValueError('refinement requires max_points and a shared or protocol scope')
    if len(config['total_honest_input_tps']) < 2:
        raise ValueError('refinement needs at least two coarse rates')
    if config['supplemental_points_or_reruns_per_curve']:
        raise ValueError('use only the explicit refinement budget, set supplemental allowance to zero')
    drop = value.get('min_slope_drop', .1)
    if type(drop) not in (float, int) or not 0 < drop <= 1:
        raise ValueError('refinement min_slope_drop must be in (0, 1]')
    separate = value.get('scope') == 'protocol'
    return {**({'scope': 'protocol'} if separate else {}),
            'max_points': contract.integer(value['max_points'], 1, 2 if separate else 16, 'refinement max_points'),
            'min_step_tps': contract.integer(value.get('min_step_tps', 1), 1, 500_000, 'min_step_tps'),
            'min_slope_drop': drop}


def per_protocol(config):
    return config.get('refinement', {}).get('scope') == 'protocol'


def trial_limit(config):
    """Maximum extra trials per committee, including all repeats."""
    count = len(config['protocols'])
    if 'schedule' in config and per_protocol(config):
        # A protocol with a single coarse point cannot nominate an interval.
        count = sum(sum(e['protocol'] == p for e in config['schedule']) >= 2
                    for p in config['protocols'])
    return count * config['refinement']['max_points'] * config['repeats']


def _medians(plan, rows, nodes):
    config = plan['config']
    by_id = {r['trial_id']: r for r in rows}
    if len(by_id) != len(rows):
        raise ValueError('duplicate trial in sweep evidence')
    grouped = {p: {rate: [] for rate in config['total_honest_input_tps']}
               for p in config['protocols']}
    for trial in plan['trials']:
        if trial['nodes'] != nodes or trial['case'] != 'healthy':
            continue
        row = by_id.get(trial['id'])
        rate, protocol = trial['total_honest_input_tps'], trial['protocol']
        if (not row or row['status'] not in ('passed', 'completed') or
                (row['nodes'], row['protocol'], row['rate'], row['case']) !=
                (nodes, protocol, rate, 'healthy')):
            raise ValueError('refinement requires every planned healthy trial')
        m = row.get('metrics') or {}
        value = m.get('goodput_tps')
        if (type(value) not in (float, int) or not math.isfinite(value) or value < 0 or
                m.get('scheduled') != rate * config['duration']['measure_s']):
            raise ValueError('refinement requires the planned population and measured goodput')
        grouped[protocol][rate].append(value)
    if any(len(values) != config['repeats'] for g in grouped.values() for values in g.values()):
        raise ValueError('refinement requires every repeat')
    return {p: [median(g[r]) for r in config['total_honest_input_tps']] for p, g in grouped.items()}


def _trial(plan, nodes, protocol, rate, repeat):
    trial = {'nodes': nodes, 'protocol': protocol, 'case': 'healthy',
             'total_honest_input_tps': rate, 'repeat': repeat, 'phase': 'refined'}
    return dict(trial, id=contract.digest([plan['plan_sha256'], trial])[:24])


def _evidence(trial, by_id, seconds):
    """Require a complete measured window, including transactions unfinished at drain."""
    row = by_id.get(trial['id'])
    rate = trial['total_honest_input_tps']
    if (not row or row.get('rate') != rate or row.get('phase') != trial.get('phase', 'coarse')
            or any(row.get(k) != trial[k] for k in ('nodes', 'protocol', 'case', 'repeat'))):
        raise ValueError('missing or mismatched trial in protocol refinement')
    if row['status'] in ('failed', 'interrupted', 'not_run'):
        return None
    metrics = row.get('metrics') or {}
    value = metrics.get('goodput_tps')
    count = metrics.get('measurement_completion_count')
    completed, admitted = metrics.get('completed'), metrics.get('admitted')
    if (row['status'] not in ('passed', 'completed')
            or type(value) not in (int, float) or not 0 <= value <= rate
            or type(metrics.get('scheduled')) is not int or metrics['scheduled'] != rate * seconds
            or type(count) is not int or type(completed) is not int
            or not 0 <= count <= completed <= metrics['scheduled']
            or (admitted is not None and (type(admitted) is not int
                                          or not completed <= admitted <= metrics['scheduled']))
            or not math.isclose(value * seconds, count, rel_tol=0, abs_tol=1e-6)):
        raise ValueError('protocol refinement requires consistent measured goodput and counts')
    return value


def _slope(lo, hi, before, after):
    return min(1., max(0., (after - before) / (hi - lo)))


def _bisection(plan, rows, nodes, opts, first_only):
    """Choose each curve's strongest bend, then bisect once more using its midpoint."""
    cfg = plan['config']
    seconds = cfg['duration']['measure_s']
    by_id = {r['trial_id']: r for r in rows}
    if len(by_id) != len(rows):
        raise ValueError('duplicate trial in sweep evidence')
    coarse = {p: {} for p in cfg['protocols']}
    for trial in plan['trials']:
        if trial['nodes'] == nodes and trial['case'] == 'healthy':
            values = coarse[trial['protocol']].setdefault(trial['total_honest_input_tps'], [])
            values.append(_evidence(trial, by_id, seconds))
    curves, groups = {}, []
    threshold, step = opts['min_slope_drop'], opts['min_step_tps']
    for p, samples in coarse.items():
        rates = sorted(samples)
        curve = curves[p] = dict(coarse_rates=rates)
        if any(len(v) != cfg['repeats'] for v in samples.values()):
            raise ValueError('missing protocol refinement repeat')
        if any(None in v for v in samples.values()):
            curve['skipped'] = 'unsuccessful coarse trial'
            continue
        values = curve['median_goodput_tps'] = [median(samples[r]) for r in rates]
        if len(rates) < 2:
            curve['skipped'] = 'fewer than two coarse rates'
            continue
        slopes = [values[0] / rates[0]] + [
            _slope(lo, hi, values[i], values[i+1]) for i, (lo, hi) in enumerate(zip(rates, rates[1:]))]
        drops = curve['slope_drops'] = [round(a-b, 12) for a, b in zip(slopes, slopes[1:])]
        i = drops.index(max(drops))
        lo, hi = rates[i:i+2]
        if drops[i] < threshold or hi - lo < 2 * step:
            curve['skipped'] = 'below slope threshold' if drops[i] < threshold else 'interval too small'
            continue
        curve['reference_slope'] = slopes[i]
        groups.append(dict(protocol=p, rate=(lo+hi)//2, bracket=[lo, hi], round=1))
    decision = dict(method='protocol-bisection-v1', nodes=nodes, parameters=opts,
                    curves=curves, groups=groups)
    if first_only or opts['max_points'] == 1 or not groups:
        return decision
    # Do not dispatch any second midpoint until every first group is recorded.
    first = {g['protocol']: [_trial(plan, nodes, g['protocol'], g['rate'], i)
                             for i in range(cfg['repeats'])] for g in groups}
    if any(t['id'] not in by_id for group in first.values() for t in group):
        return decision
    for group in groups.copy():
        p, mid = group['protocol'], group['rate']
        lo, hi = group['bracket']
        curve = curves[p]
        values = [_evidence(t, by_id, seconds) for t in first[p]]
        if None in values:
            curve['second_skipped'] = 'unsuccessful first midpoint'
            continue
        middle = curve['midpoint_goodput_tps'] = median(values)
        before = curve['median_goodput_tps'][curve['coarse_rates'].index(lo)]
        if round(curve['reference_slope'] - _slope(lo, mid, before, middle), 12) >= threshold:
            hi = mid
        else:
            lo = mid
        if hi - lo >= 2 * step:
            groups.append(dict(protocol=p, rate=(lo+hi)//2, bracket=[lo, hi], round=2))
        else:
            curve['second_skipped'] = 'interval too small'
    return decision


def decide(plan, rows, nodes, *, first_only=False):
    """Use the shared marginal rule unless protocol bisection is explicitly requested."""
    config = plan['config']
    opts = settings(config)
    if not opts or nodes not in config['committees']:
        raise ValueError('refinement outside plan')
    if per_protocol(config):
        return _bisection(plan, rows, nodes, opts, first_only)
    rates = config['total_honest_input_tps']
    curves = _medians(plan, rows, nodes)
    scores = [0.] * (len(rates) - 1)
    for values in curves.values():
        previous = min(1., values[0] / rates[0])
        drops = []
        for i, (lo, hi) in enumerate(zip(rates, rates[1:])):
            slope = min(1., max(0., (values[i + 1] - values[i]) / (hi - lo)))
            drops.append(round(previous - slope, 12))
            previous = slope
        # A single protocol contributes its strongest change only. Smaller
        # changes farther into the plateau should not consume the shared budget.
        i = drops.index(max(drops))
        scores[i] = max(scores[i], drops[i])

    # Divide the strongest intervals evenly. A diminishing weight gives
    # distinct bends a chance to receive points even when a protocol stalls.
    counts = [0] * len(scores)
    for _ in range(opts['max_points']):
        choices = [i for i, score in enumerate(scores)
                   if score >= opts['min_slope_drop'] and
                   rates[i+1] - rates[i] >= (counts[i] + 2) * opts['min_step_tps']]
        if not choices:
            break
        best = max(choices, key=lambda i: (scores[i] / (counts[i] + 1), -i))
        counts[best] += 1
    chosen = [rates[i] + j * (rates[i+1] - rates[i]) // (count + 1)
              for i, count in enumerate(counts) for j in range(1, count + 1)]
    return {'method': 'marginal-goodput-v1', 'nodes': nodes, 'parameters': opts,
            'coarse_rates': rates, 'median_goodput_tps': curves,
            'slope_drops': scores, 'rates': chosen}


def supplemental(plan, decision):
    config = plan['config']
    nodes = decision['nodes']
    if per_protocol(config):
        return [_trial(plan, nodes, group['protocol'], group['rate'], repeat)
                for group in decision['groups'] for repeat in range(config['repeats'])]
    rng = random.Random(contract.digest([plan['plan_sha256'], nodes, 'refined']))
    result = []
    for rate in decision['rates']:
        protocols = list(config['protocols'])
        rng.shuffle(protocols)
        for protocol in protocols:
            for repeat in range(config['repeats']):
                result.append(_trial(plan, nodes, protocol, rate, repeat))
    return result


def trials(plan, state):
    """Reconstruct the authorized grid, including decisions made before interruption."""
    decisions = state.get('refinements', {})
    committees = plan['config']['committees']
    if not isinstance(decisions, dict) or set(decisions) - set(map(str, committees)):
        raise ValueError('refinement committees differ from plan')
    if ('refinement' in plan['config'] and state.get('status', '').startswith('completed')
            and set(decisions) != set(map(str, committees))):
        raise ValueError('completed sweep is missing a refinement decision')
    out = []
    for n in committees:
        cells = [t for t in plan['trials'] if t['nodes'] == n]
        out.extend(t for t in cells if t['case'] == 'healthy')
        if str(n) in decisions:
            expected = decide(plan, state['rows'], n)
            if (per_protocol(plan['config']) and decisions[str(n)] != expected
                    and not state.get('status', '').startswith('completed')):
                # The last first-round receipt can precede the durable second decision.
                expected = decide(plan, state['rows'], n, first_only=True)
            if contract.digest(decisions[str(n)]) != contract.digest(expected):
                raise ValueError('saved refinement differs from measured coarse results')
            out.extend(supplemental(plan, expected))
        out.extend(t for t in cells if t['case'] != 'healthy')
    if per_protocol(plan['config']):
        ids = [r['trial_id'] for r in state['rows']]
        if ids != [t['id'] for t in out[:len(ids)]]:
            raise ValueError('protocol refinement order differs from recorded decisions')
    import refinement_budget
    refinement_budget.verify(plan, state)
    return out

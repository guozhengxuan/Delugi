"""Bounded, deterministic refinement of a shared open-loop load grid.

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
            set(value) - {'max_points', 'min_step_tps', 'min_slope_drop'}):
        raise ValueError('refinement requires max_points and optional min_step_tps, min_slope_drop')
    if len(config['total_honest_input_tps']) < 2:
        raise ValueError('refinement needs at least two coarse rates')
    if config['supplemental_points_or_reruns_per_curve']:
        raise ValueError('use only the explicit refinement budget, set supplemental allowance to zero')
    drop = value.get('min_slope_drop', .1)
    if type(drop) not in (float, int) or not 0 < drop <= 1:
        raise ValueError('refinement min_slope_drop must be in (0, 1]')
    return {'max_points': contract.integer(value['max_points'], 1, 16, 'refinement max_points'),
            'min_step_tps': contract.integer(value.get('min_step_tps', 1), 1, 500_000, 'min_step_tps'),
            'min_slope_drop': drop}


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


def decide(plan, rows, nodes):
    """Rank drops in marginal measured throughput, sharing added rates across protocols."""
    config = plan['config']
    opts = settings(config)
    if not opts or nodes not in config['committees']:
        raise ValueError('refinement outside plan')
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
    rng = random.Random(contract.digest([plan['plan_sha256'], nodes, 'refined']))
    result = []
    for rate in decision['rates']:
        protocols = list(config['protocols'])
        rng.shuffle(protocols)
        for protocol in protocols:
            for repeat in range(config['repeats']):
                trial = {'nodes': nodes, 'protocol': protocol, 'case': 'healthy',
                         'total_honest_input_tps': rate, 'repeat': repeat, 'phase': 'refined'}
                result.append(dict(trial, id=contract.digest([plan['plan_sha256'], trial])[:24]))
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
            if decisions[str(n)] != expected:
                raise ValueError('saved refinement differs from measured coarse results')
            out.extend(supplemental(plan, expected))
        out.extend(t for t in cells if t['case'] != 'healthy')
    import refinement_budget
    refinement_budget.verify(plan, state)
    return out

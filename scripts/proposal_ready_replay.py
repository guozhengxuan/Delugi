"""Audit frozen-pool target selection and execution-associated milestones in healthy traces."""
import delugi_trace as dt
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path
from statistics import fmean

import phase_delta_comparison as phase
import wan_delta_utc as wan


def available_target(frontier, endpoints, tip, *, observed_candidates=False):
    """Reproduce a healthy four-node run with one contiguous branch per producer."""
    usable = sorted((h for h in endpoints if frontier < h <= tip), reverse=True)
    target = usable[1] if len(usable) >= 2 else frontier
    if observed_candidates and frontier == 0:
        # Above the leader's contiguous tip the only constructible links are
        # genesis-to-target and target-to-identical-tip, both with empty proofs.
        for height, witnesses in Counter(endpoints).items():
            if witnesses >= 2:
                target = max(target, height)
    return target


def delugi_journal(root):
    by_round, origin_events, all_ids, receiver_ids = {}, {}, {}, []
    counts = Counter()
    stages = defaultdict(list)
    misses = defaultdict(list)
    for node in range(4):
        doc = phase.read(root / 'causal-traces' / f'replica-{node}.json')
        phase.require(doc['replica'] == node and doc['dropped'] == 0, 'incomplete trace')
        current = dt.entry_observations(doc)
        quorum_event = dt.quorum_event(current)
        arrivals = [[] for _ in range(4)]
        events = defaultdict(dict)
        seen = {}
        for e in doc['events']:
            t, name, r, d = e['at_us'], e['event'], e['round'], e['detail']
            if name in ('batch_sealed', 'batch_stored') and d.get('inserted', True):
                k, h = d['producer'], d['height']
                key = bytes(d['exact_batch_id']).hex()
                phase.unique(seen, (k, h), key, 'stored batch at receiver')
                if name == 'batch_sealed':
                    phase.require(node == k, 'batch sealed at wrong producer')
                    phase.unique(all_ids, (k, h), key, 'original batch')
                arrivals[k].append((t, h))
            elif name in (quorum_event, 'input_membership', 'input_fixed', 'proposal_ready',
                          'direct_commit', 'prefix_release', 'admission', 'history_quorum'):
                phase.unique(events[r], name, e, 'round event')
            elif name == 'ordering_outbox' and d['kind'] == 'PROPOSE':
                phase.unique(events[r], 'emit', e, 'emission')
        receiver_ids.append(seen)
        for stream in arrivals:
            stream.sort()
            phase.require([h for _, h in stream] == list(range(1, len(stream) + 1)),
                          'requires contiguous single-branch arrivals without reorder or repair')
        for r, row in events.items():
            if 'direct_commit' in row and 'prefix_release' in row:
                d, p = row['direct_commit'], row['prefix_release']
                phase.require(d['detail']['digest'] == p['detail']['digest'], 'delivery digest mismatch')
                origin_events[node, r] = d['at_us'], p['at_us']
            if 'emit' not in row:
                continue
            phase.require(node == (r-1) % 4, 'unexpected proposer')
            phase.unique(by_round, r, row, 'proposed round')
            input_event = row['input_membership']
            m = input_event['detail']
            observed_candidates = 'selected_checkpoints' in m
            pool = m['pool']
            signers = [o['signer'] for o in pool]
            dt.validate_pool(row[quorum_event]['detail']['signers'], signers, node, 4, current)
            if current:
                phase.require(row['input_fixed']['detail']['signers'] == signers, 'fixed input signers disagree')
            freeze, fixed, ready, emit = [row[k]['at_us'] for k in
                (quorum_event, 'input_fixed', 'proposal_ready', 'emit')]
            phase.require(freeze <= input_event['start_us'] <= input_event['at_us'] <= fixed <= ready <= emit,
                          'proposal cutoffs out of order')
            stages['first_quorum_to_propose_ready_ms' if current else 'freeze_to_propose_ready_ms'].append((ready-freeze)/1000)
            stages['enter_to_fixed_input_ms'].append((fixed-row['admission']['at_us'])/1000)
            history_ready = row['admission']['at_us']
            if r > 3:
                phase.require(row['history_quorum']['detail']['horizon'] == r-3,
                              'incorrect history horizon')
                history_ready = max(history_ready, row['history_quorum']['at_us'])
            phase.require(history_ready <= ready, 'history was incomplete at proposal readiness')
            slack = max(0, history_ready-freeze)
            counts['proposals_with_positive_history_slack'] += int(slack > 0)
            stages['positive_part_of_quorum_to_history_ready_ms' if current else 'positive_part_of_freeze_to_history_ready_ms'].append(slack/1000)
            for k, frontier in enumerate(m['frontier_heights']):
                counts['coordinates'] += 1
                endpoints = [o['heights'][k] for o in pool]
                ticks = [input_event['start_us'] if current else freeze, ready, emit]
                tips = [bisect_right(arrivals[k], (t, float('inf'))) for t in ticks]
                actual = m['target_heights'][k]
                phase.require(m['local_heights'][k] == (tips[0] if current else max(tips[0], frontier)) and
                              available_target(frontier, endpoints, tips[0], observed_candidates=observed_candidates) == actual,
                              'failed to reproduce original constructor cutoff')
                if sorted(endpoints)[-2] > actual:
                    counts['coordinates_below_observation_ceiling'] += 1
                    for h in range(actual + 1, sorted(endpoints)[-2] + 1):
                        misses[k, h].append(r)
                for label, tip in zip(('ready', 'emit'), tips[1:]):
                    if available_target(frontier, endpoints, tip, observed_candidates=observed_candidates) > actual:
                        counts[f'{label}_improved_coordinates'] += 1
                counts['local_tip_advanced_before_ready'] += int(tips[1] > tips[0])
    phase.require(all(seen == all_ids for seen in receiver_ids), 'replicas disagree on exact batch identities')
    return by_round, origin_events, all_ids, misses, counts, stages


def raptr_journal(root):
    result = {}
    for node in range(4):
        directory = root/'replicas'/f'node-{node}'
        doc = phase.read(directory/'latency-trace.json')
        _, _, commits, _, released = phase.raptr.indexes(doc['events'])
        for out in phase.journal(directory/'output.jsonl'):
            block = phase.raptr.block_key(out['block'])
            section = (*block, phase.raptr.section_key(out['section']))
            for batch in out['batches']:
                for tx in batch['transactions']:
                    if tx['own_credit']:
                        phase.require(tx['origin'] == node, 'wrong output origin')
                        phase.unique(result, (node, tx['sequence']), (block[0], commits[section],
                            released[section], out['append_us'], phase.raptr.batch_key(batch['key'])),
                            'credited native output')
    return result


def summarize(spans):
    return {name: [round(fmean(getattr(s, key) for s in group) / 1000, 4)
                   for key in ('lo', 'est', 'hi')] for name, group in spans.items()}


def analyze(delugi, raptr, samples):
    rounds, d_events, ids, misses, counts, timing = delugi_journal(delugi)
    r_events = raptr_journal(raptr)
    validated, rows = phase.compare(delugi, raptr)
    clocks = [json.loads(line) for line in samples.read_bytes().splitlines()]
    result = {}
    missed_counts = Counter()
    positive_batches = set()
    for name, root in [('delugi', delugi), ('raptr', raptr)]:
        cohort = [row for row in rows if row['protocol'] == name]
        phase.require(len(cohort) == validated[name]['validation']['covered'], 'cohort coverage')
        trial = wan.Trial(root, name, clocks, cohort)
        spans = defaultdict(list)
        for row in cohort:
            node, r = row['origin'], row['execution_round']
            origin = trial.clocks[node].point
            proposal = trial.props[r]
            emit = proposal['emit']
            start = origin(row.get('broadcast_us', row['seal_us']))
            if name == 'delugi':
                key = (node, row['height'])
                phase.require(ids[key] == row['batch'], 'batch identity mismatch')
                first = min(p['emit'].utc.est for p in trial.props.values()
                            if dt.selects_batch(p['input'], node, row['height'], validated['delugi']['entry_observations']))
                num = sum(trial.props[rr]['emit'].utc.est < first for rr in misses[key])
                missed_counts[num] += 1
                if num:
                    positive_batches.add(key)
                commit, release = d_events[node, r]
                fixed = trial.clocks[emit.host].point(rounds[r]['input_fixed']['at_us'])
                spans['broadcast_to_fixed_input'].append(wan.elapsed(start, fixed))
                spans['fixed_input_to_emit'].append(wan.elapsed(fixed, emit))
            else:
                native_round, commit, release, append, batch_key = r_events[node, row['sequence']]
                phase.require(native_round == r and append == row['output_us'] and
                              batch_key == tuple(row['batch']), 'native section mismatch')
            end = origin(row['output_us'])
            spans['broadcast_to_emit'].append(wan.elapsed(start, emit))
            spans['emit_to_origin_commit'].append(wan.elapsed(emit, origin(commit)))
            # A later overlapping certificate can resolve a Delugi descriptor before
            # its own round's origin-local direct certificate. Preserve signed intervals.
            spans['origin_commit_to_prefix_release'].append(wan.elapsed(origin(commit), origin(release)))
            spans['release_to_origin_output'].append(wan.elapsed(origin(release), end))
            spans['broadcast_to_origin_output'].append(wan.elapsed(start, end))
        mean = summarize(spans)
        legs = ['broadcast_to_emit', 'emit_to_origin_commit', 'origin_commit_to_prefix_release',
                'release_to_origin_output']
        residual = sum(mean[k][1] for k in legs) - mean['broadcast_to_origin_output'][1]
        phase.require(abs(residual) < 0.1, 'central estimates do not telescope')
        result[name] = {'requests': len(cohort), 'execution_associated_mean_ms_lower_estimate_upper': mean,
                        'center_additivity_residual_ms': round(residual, 4),
                        'release_preceded_own_certificate': sum(s.est < 0 for s in spans[legs[2]])}
    current = validated['delugi'].get('entry_observations')
    result['delugi_proof_pool_replay' if current else 'delugi_frozen_pool_replay'] = {
        'proposals':len(rounds), 'distinct_origin_batches':len(ids), **counts,
        'ready_improved_coordinates':counts['ready_improved_coordinates'],
        'emit_improved_coordinates':counts['emit_improved_coordinates'],
        'covered_but_omitted_at_earlier_emission_count_per_request': dict(sorted(missed_counts.items())),
        'distinct_batches_with_earlier_supported_omission_at_central_clock_estimate':len(positive_batches),
        'all_proposal_leader_clock_means_ms':{name:round(fmean(vals),4) for name,vals in timing.items()}}
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('delugi', 'raptr', 'clock-samples', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    result = analyze(args.delugi, args.raptr, args.clock_samples)
    args.output.write_text(json.dumps(result, indent=2)+'\n')

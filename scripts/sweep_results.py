"""Normalize origin-local sweep evidence from the eight integrated profiles.

Counts have two cutoffs. Throughput uses the half-open measurement window.
Cohort latency and completion include the subsequent bounded drain. A missing
observation never becomes a zero-duration sample.
"""
from __future__ import annotations

from collections import defaultdict
from contextlib import closing
import csv
import hashlib
import json
import math
from pathlib import Path
import sqlite3
from statistics import median

import campaign_traffic


SUCCESS = ('completed', 'passed', 'verified')
QUANTILES = ('p50', 'p95', 'p99')
ENDPOINTS = {'admission': 'admission_to_output', 'end_to_end': 'scheduled_to_output'}


def _legacy_moonshot(reduced):
    """Older signed Moonshot ledgers expose scheduled latency of finishers only."""
    planned = reduced['planned_requests']
    done = reduced['origin_local_delivered']
    endpoint = {}
    for q in QUANTILES:
        sample = reduced['latency_us'][q]
        exact = sample is not None and done == planned
        endpoint[q] = {'value_ms': sample / 1000 if exact else None,
                       'status': 'observed' if exact else 'unavailable'}
    return {'scheduled': planned, 'completed': done, 'unfinished': planned - done,
            'endpoint_contract': 'Historical scheduled-to-output only. Incomplete cohort ranks unavailable.',
            'scheduled_to_output': endpoint,
            'window': {'completion_count': reduced['window_origin_local_delivered'],
                       'unique_completion_tps': reduced['window_goodput_tps']}}


def _moonshot_limits(controls):
    """Extract only the selected native proposal limit, preserving its unit."""
    if not isinstance(controls, dict):
        raise ValueError('missing Moonshot proposal controls')
    limits = {key: controls[key] for key in ('max_block_bytes', 'max_block_txs') if key in controls}
    if len(limits) > 1 or any(type(v) is not int or v <= 0 for v in limits.values()):
        raise ValueError('invalid Moonshot proposal limit')
    return limits


def local_result(protocol, trial_directory):
    """Load a runner's --output directory, preserving the outer verification status."""
    directory = Path(trial_directory)
    path = directory / 'manifest.json'
    if path.is_symlink():
        raise ValueError('refusing a linked trial manifest')
    raw = path.read_bytes()
    manifest = json.loads(raw)
    trial = manifest.get('trial', manifest) if protocol == 'delugi' else manifest
    status = manifest['status']
    if status == 'verified' and protocol == 'commit-moonshot':
        status = 'completed'
    reduced = trial.get('reduction', trial)
    cohort = reduced.get('cohort')
    if cohort is None and protocol.startswith('simpleit-'):
        cohort = reduced.get('metrics')
    if cohort is None and protocol == 'commit-moonshot' and 'planned_requests' in reduced:
        cohort = _legacy_moonshot(reduced)
    if cohort is None:
        cohort = trial.get('comparison', {}).get('cohort')
    if status in SUCCESS and not cohort:
        raise ValueError(f'{protocol} lacks a verified trial cohort')
    # Do not replicate machine paths, launch commands, keys or signed journals.
    result = {'status': status, 'protocol': protocol, 'runner_status': manifest['status'],
              'local_manifest_sha256': hashlib.sha256(raw).hexdigest(),
              'reduction': {'cohort': cohort}}
    if protocol == 'raptr':
        for key in ('transaction_authentication', 'completion_endpoint'):
            if key in reduced:
                result['reduction'][key] = reduced[key]
    for source in (trial, reduced):
        if 'origin_stages' in source:
            result.update(origin_stages=source['origin_stages'], stage_run_id=source['stage_run_id'])
            break
    for key in ('error', 'warmup_us', 'traffic_ledger', 'total_run_tcp_written_bytes', 'fault_recovery_evidence',
                'signature_mode', 'threshold_metrics', 'threshold_public_sha256', 'native_qc_binds_lane_tip_map',
                'qc_signer_identities_available', 'use_fast_path'):
        if key in trial:
            result[key] = trial[key]
    if protocol == 'delugi':
        for key in ('proposal_compression', 'proposal_compression_role', 'proposal_compression_stats',
                    'compact_vote', 'compact_vote_role', 'compact_vote_proof_sha256', 'descriptor_repair'):
            if key in trial:
                result[key] = trial[key]
    elif protocol == 'commit-moonshot' and 'controls' in trial:
        import moonshot_budget
        result['controls'] = {**_moonshot_limits(trial['controls']),
                              **moonshot_budget.recorded_dissemination(trial['controls'])}
    elif protocol == 'simpleit-mempool':
        run = trial.get('run', {})
        for key in ('signature_mode','threshold_lanes_only','author_collected','threshold_public_sha256','ordering_rbc','use_fast_path'):
            if key in run:
                result[key] = run[key]
    elif protocol.startswith('autobahn') and 'native_output_evidence' in trial:
        result['slot_counts'] = [{k: proof[k] for k in ('id','complete_slots','fast_slots','slow_slots')}
                                 for proof in trial['native_output_evidence']['replicas']]
    if manifest.get('error'):
        result['error'] = manifest['error']
    comparison = trial.get('comparison', {})
    if (comparison.get('protocol') not in (None, protocol)
            or manifest.get('protocol') not in (None, protocol)
            or manifest.get('run', {}).get('variant') not in (None, protocol)):
        raise ValueError('trial protocol differs from the selected profile')
    result['comparison'] = {k: comparison[k] for k in
                            ('traffic_boundary', 'replica_tcp_written_bytes', 'replica_tcp_read_bytes')
                            if k in comparison}
    for key in ('traffic', 'population', 'populations', 'payload_recovery'):
        if key in reduced:
            result['reduction'][key] = reduced[key]
    return with_output_gaps(result, directory) if status in SUCCESS else result


def check_authentication(result, enabled, *, recorded_mode=None):
    """Reject silent fallbacks and inconsistent operation counters on replay."""
    from baselines import autobahn_threshold as auth
    expected_mode = auth.mode(enabled)
    # Only a saved, explicitly dual-mode resolution can select the historical
    # verifier on replay. Live dispatch always requires the current mode.
    if enabled and recorded_mode == auth.LEGACY_DUAL_MODE:
        expected_mode = recorded_mode
    if (recorded_mode not in (None, expected_mode)
            or result.get('signature_mode', 'ed25519') != expected_mode):
        raise ValueError('Autobahn signature mode differs from resolved controls')
    if expected_mode == auth.COMPACT_MODE and result.get('qc_signer_identities_available') is not False:
        raise ValueError('compact threshold QCs cannot identify signers')
    if not enabled:
        return
    counters = result.get('threshold_metrics') or {}
    fingerprint = result.get('threshold_public_sha256')
    if (not isinstance(fingerprint, str) or len(fingerprint) != 64
            or result.get('native_qc_binds_lane_tip_map') is not True or not counters.get('by_replica')):
        raise ValueError('missing Autobahn threshold authentication evidence')
    expected = auth.summarize(counters['by_replica'], [], fingerprint)
    if any(counters.get(k) != expected[k] for k in ('phases', 'totals', 'public_sha256')):
        raise ValueError('Autobahn threshold operation summary changed')
    auth.require_consensus_operations(expected['phases'])


def check_controls(result, row, options, *, recorded_mode=None):
    """Check signing, fast-path and proposal controls on live runs and replay."""
    p = row['protocol']
    if p == 'raptr':
        reduced = result.get('reduction', result)
        expected = options.get('transaction_authentication', 'fully_verified')
        if (expected not in ('fully_verified', 'consensus_only')
                or reduced.get('transaction_authentication', 'fully_verified') != expected):
            raise ValueError('Raptr transaction authentication differs from plan')
        from run_raptr_sustained import MANIFEST_COHORT
        manifest = reduced.get('cohort', {}).get('endpoint_contract') == MANIFEST_COHORT
        if manifest != (expected == 'consensus_only'):
            raise ValueError('Raptr measurement endpoint differs from plan')
    if row.get('warmup_s'):
        cohort = result.get('reduction',result).get('cohort',{})
        if (result.get('warmup_us') != row['warmup_s']*1_000_000
                or cohort.get('warmup',{}).get('duration_us') != result.get('warmup_us')
                or cohort.get('measurement_us') != row['duration_s']*1_000_000
                or cohort.get('scheduled') != row['rate']*row['duration_s']):
            raise ValueError('measured cohort differs from declared warmup or offered population')
    if p == 'delugi':
        from spec_provenance import PROPOSAL_COUNTERS, compression_profile, valid_proposal_counts
        from spec_provenance import compact_vote_profile
        vote = compact_vote_profile(options.get('compact_vote', False), options.get('ordering_mode', 'recovery'))
        keys = ('compact_vote', 'compact_vote_role', 'compact_vote_proof_sha256')
        if vote != {k: result[k] for k in keys if k in result}:
            raise ValueError('Delugi compact_vote differs from requested profile')
        if vote:
            repairs = result.get('descriptor_repair')
            if (not isinstance(repairs, dict) or len(repairs) != row['nodes']
                    or set(map(str, repairs)) != {str(i) for i in range(row['nodes'])}):
                raise ValueError('missing descriptor repair observations')
            for counters in repairs.values():
                if (not isinstance(counters, dict) or set(counters) != {'requests', 'replies', 'accepted', 'pending'}
                        or any(type(v) is not int or v < 0 for v in counters.values())
                        or counters['accepted'] + counters['pending'] > counters['requests']):
                    raise ValueError('inconsistent descriptor repair counters')
        elif 'descriptor_repair' in result:
            raise ValueError('unexpected descriptor repair observations')
        expected = compression_profile(options.get('proposal_compression', 'off'))
        if (result.get('proposal_compression', 'off') != expected.get('proposal_compression', 'off')
                or result.get('proposal_compression_role') != expected.get('proposal_compression_role')):
            raise ValueError('Delugi proposal compression differs from resolved controls')
        if not expected:
            if 'proposal_compression_stats' in result:
                raise ValueError('unexpected Delugi proposal compression evidence')
            return
        report = result.get('proposal_compression_stats')
        if not isinstance(report, dict):
            raise ValueError('missing Delugi proposal compression evidence')
        members = report.get('per_replica', {})
        whole = report.get('whole_run')
        window = report.get('measurement_window')
        if (not isinstance(members, dict) or len(members) != row['nodes']
                or set(map(str, members)) != {str(i) for i in range(row['nodes'])}
                or not all(valid_proposal_counts(r, drained=True) for r in members.values())
                or not valid_proposal_counts(whole, drained=True)
                or not valid_proposal_counts(window, drained=False)
                or any(window[k] > whole[k] or sum(r[k] for r in members.values()) != whole[k]
                       for k in PROPOSAL_COUNTERS)):
            raise ValueError('inconsistent Delugi proposal compression evidence')
    elif p == 'commit-moonshot':
        import moonshot_budget
        controls = result.get('controls', {})
        if (not isinstance(controls, dict) or
                moonshot_budget.recorded_dissemination(controls) != moonshot_budget.dissemination(options)):
            raise ValueError('Moonshot dissemination differs from resolved controls')
        if 'proposal_budget' in options:
            # Live dispatch supplies the effective budget, including a derived count in byte mode.
            expected = _moonshot_limits(moonshot_budget.native_limit(options['proposal_budget']))
        else:
            # Resume and offline analysis supply the raw protocol options.
            expected = _moonshot_limits(options) or {'max_block_bytes': moonshot_budget.DEFAULT_BLOCK_BYTES}
            digest = result.get('local_manifest_sha256')
            if ('max_block_txs' in expected and 'controls' not in result
                    and isinstance(digest, str) and len(digest) == 64):
                # Older local count-only summaries retained just the manifest digest.
                return
        if _moonshot_limits(result.get('controls')) != expected:
            raise ValueError('Moonshot proposal limit differs from resolved controls')
    elif p in ('autobahn','autobahn-blips'):
        from baselines import autobahn_threshold as auth
        enabled = options.get('threshold_signatures',False)
        check_authentication(result, enabled, recorded_mode=recorded_mode)
        fast = options.get('use_fast_path',True)
        if result.get('use_fast_path',True) is not fast or type(fast) is not bool:
            raise ValueError('Autobahn fast-path setting differs from requested policy')
        # Legacy Ed25519 cache runs may have no unified typed verifier.
        if 'slot_counts' in result or 'native_output' in result or not fast:
            slots = result.get('slot_counts')
            if slots is None:
                slots = [r['proof']['replicas'][0] for r in result.get('native_output',{}).values()]
            auth.check_fast_path(slots,fast,result['threshold_metrics']['phases'] if enabled else None)
    elif p == 'simpleit-mempool':
        from baselines import simpleit_remote
        expected = simpleit_remote.profile(options)
        if (recorded_mode not in (None,expected['signature_mode'])
                or result.get('signature_mode','native') != expected['signature_mode']
                or result.get('threshold_lanes_only',False) is not expected['threshold_lanes_only']
                or result.get('author_collected',False) is not expected.get('author_collected',False)
                or result.get('use_fast_path',False) is not False or result.get('ordering_rbc','opt-rbc')!='opt-rbc'):
            raise ValueError('Simple-IT mempool signature scope or ordering differs from requested policy')
        if not expected['threshold_signatures']:
            if result.get('threshold_public_sha256') or result.get('threshold_metrics'):
                raise ValueError('unexpected Simple-IT threshold evidence in native run')
            return
        from run_simpleit_local import summarize_threshold
        fingerprint = result.get('threshold_public_sha256')
        counters = result.get('threshold_metrics') or {}
        if (not isinstance(fingerprint,str) or len(fingerprint)!=64 or not counters.get('by_replica')
                or result.get('ordering_rbc')!='opt-rbc' or result.get('use_fast_path') is not False):
            raise ValueError('missing Simple-IT threshold deployment evidence')
        summary = summarize_threshold(counters['by_replica'], dict(nodes=row['nodes'],case=row['case'],
                                     threshold_public_sha256=fingerprint,**expected))
        if counters != summary:
            raise ValueError('Simple-IT threshold operation summary changed')


def with_output_gaps(result, trial_directory):
    """Measure gaps within each origin's own window, including both edges.

    An entire window without output is a full-window observed gap. End gaps
    need not end in recovery. No inter-host timestamps are subtracted.
    """
    cohort = result.get('reduction', result).get('cohort')
    if not cohort or 'output_gaps' in result:
        return result
    directory = Path(trial_directory)
    files = ('trial/cohort.sqlite', 'cohort.sqlite', 'cohorts.sqlite', 'cohort-reduction.sqlite')
    path = next((directory / name for name in files if (directory / name).is_file()), None)
    if path is None:
        return result
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError('refusing a linked cohort database')
    origins = {r['origin']: r for r in cohort['origins']}
    stages = {r['replica']: r for r in result.get('origin_stages', [])}
    gaps = []
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro&immutable=1', uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        for origin, start, end in db.execute('SELECT replica,start,end FROM windows WHERE correct=1 ORDER BY replica'):
            if stages:
                # Use scheduled cohort membership, including completions during drain.
                # This independent endpoint sum cannot be inferred from window goodput.
                report = stages[origin]
                count, elapsed = db.execute(
                    'SELECT count(*), coalesce(sum(done-admitted),0) FROM requests '
                    'WHERE origin=? AND scheduled>=? AND scheduled<? '
                    'AND admitted IS NOT NULL AND done IS NOT NULL', (origin, start, end)).fetchone()
                if (count != report['completed'] or report['total_us'] > elapsed
                        or (report['covered'] == count and report['total_us'] != elapsed)):
                    raise ValueError('origin stages differ from verified admission-to-output durations')
            first = previous = inside = None
            count = 0
            sql = ('SELECT done FROM requests WHERE origin=? AND admitted IS NOT NULL '
                   'AND done>=? AND done<? ')
            args = (origin, start, end)
            if result.get('warmup_us'):
                sql += 'AND scheduled>=? AND scheduled<? '
                args += (start, end)
            for (stamp,) in db.execute(sql + 'ORDER BY done', args):
                if first is None:
                    first = stamp
                else:
                    inside = max(inside or 0, stamp - previous)
                previous = stamp
                count += 1
            initial = (first if first is not None else end) - start
            tail = end - (previous if previous is not None else start)
            if (origin not in origins or origins[origin].get('window_completion_count', count) != count
                    or end <= start):
                raise ValueError('cohort database and verified origin window differ')
            gaps.append({'origin': origin, 'outputs': count,
                         'first_output_ms': initial / 1000 if count else None,
                         'max_inter_output_ms': inside / 1000 if inside is not None else None,
                         'terminal_gap_ms': tail / 1000,
                         'max_gap_ms': max(initial, inside or 0, tail) / 1000})
    if (not gaps or sum(g['outputs'] for g in gaps) != cohort['window']['completion_count']
            or {g['origin'] for g in gaps} != origins.keys()):
        raise ValueError('cohort database and verified output counts or origins differ')
    # A validator with no intended traffic has no obligation to produce output.
    return {**result, 'output_gaps': [g for g in gaps if origins[g['origin']].get('scheduled', 1)]}


def _traffic(result, protocol):
    """Prefer native measurement deltas. Never substitute whole-run traffic."""
    ledger = result.get('traffic_ledger')
    if not ledger and protocol.startswith('simpleit-'):
        ledger = result.get('reduction', {}).get('traffic')
    if result.get('warmup_us') or not ledger or 'measurement_written_bytes' not in ledger:
        return campaign_traffic.normalize(protocol, result)
    measured = campaign_traffic.count(ledger['measurement_written_bytes'])
    total = ledger.get('whole_run_written_bytes')
    if total is not None and campaign_traffic.count(total) < measured:
        raise ValueError('measurement traffic exceeds whole-run traffic')
    return {'traffic_measurement_written_bytes': measured,
            'traffic_sampled_total_written_bytes': total,
            'traffic_window_quality': ('sampled host-local scrape boundaries' if protocol == 'mysticeti-c'
                                       else 'native per-operation window filtering'),
            'traffic_boundary': ledger.get('scope') or ledger.get('boundary')
                                or ledger.get('includes') or ledger.get('counter_boundary')}


def _gaps(result, reduced):
    gaps = result.get('output_gaps') or []
    # The first authenticated post-resume QC and a repaired batch are distinct
    # events. Never imply an all-replica recovery from either observation.
    repaired = (reduced.get('payload_recovery') or {}).get('matched_repairs', [])
    recovery = result.get('fault_recovery_evidence') or {}
    resumed = [event['completed_us'] - recovery['end_us']
               for node in recovery.get('replicas', [])
               for event in (node['first_postresume_qc_with_paused_signer'] or [])]
    return {'output_gap_origins': len(gaps),
            'origins_without_window_output': sum(g['outputs'] == 0 for g in gaps) if gaps else None,
            'max_origin_output_gap_ms': max((g['max_gap_ms'] for g in gaps), default=None),
            'max_inter_output_ms': max((g['max_inter_output_ms'] for g in gaps
                                        if g['max_inter_output_ms'] is not None), default=None),
            'latest_first_output_ms': max(g['first_output_ms'] for g in gaps)
                                      if gaps and all(g['outputs'] for g in gaps) else None,
            'max_matched_repair_ms': max(((r['materialized_us'] - r['dropped_us']) / 1000
                                          for r in repaired), default=None),
            'matched_repairs': len(repaired) or None,
            'max_first_postresume_qc_ms': max(resumed) / 1000 if resumed else None,
            'postresume_qc_observers': len(resumed) or None}


def _actual_offered(result, reduced, protocol):
    if result.get('warmup_us'):
        # Full native receipts do not split attempts at the schedule boundary.
        return None
    if protocol.startswith('simpleit-'):
        # Local reduction and remote typed-verifier receipts expose the same
        # populations for each honest origin. Preserve gaps in that evidence.
        sources = list((reduced.get('population') or {}).values())
        if not sources:
            sources = [host['result'].get('native_verification', {}).get('populations', {})
                       for host in result.get('hosts', {}).values()
                       if 'result' in host and not host['result'].get('cohort_excluded')]
        if sources and all('offered' in source for source in sources):
            return sum(source['offered'] for source in sources)
    return (reduced.get('populations') or {}).get('offered')


def _archive_bytes(result, protocol):
    """Count transferred evidence streams separately from replica traffic."""
    if protocol == 'raptr':
        field, key = 'collection', None
    elif protocol == 'commit-moonshot':
        field, key = 'collection', 'stream'
    else:
        field, key = 'hosts', 'evidence'
    hosts = result.get(field)
    if not hosts or not isinstance(hosts, dict):
        return None
    total = 0
    for host in hosts.values():
        record = host.get(key) if key and isinstance(host, dict) else host
        if not isinstance(record, dict) or 'archive_bytes' not in record:
            return None
        total += campaign_traffic.count(record['archive_bytes'])
    return total


def _raptr_admission(reports, nodes):
    """Whole-run initial QS batch admission, including warmup and drain."""
    if not any('batch_admission' in r for r in reports):
        return {}  # older receipts
    if len(reports) != nodes:
        raise ValueError('incomplete Raptr admission reports')
    from replica_evidence import fingerprint
    sums = ('deferred', 'resumed', 'refused', 'refused_payload_bytes', 'waiting_frames', 'waiting_bytes')
    maxima = ('peak_bytes', 'peak_frames')
    counts = dict.fromkeys((*sums, *maxima, 'local_waits'), 0)

    def counter(row, name):
        value = row.get(name)
        if type(value) is not int or not 0 <= value < 2**64:
            raise ValueError('invalid Raptr batch admission counter')
        return value

    for i, report in enumerate(reports):
        a = report.get('batch_admission')
        if (not isinstance(a, dict) or not isinstance(a.get('peers'), list)
                or report.get('origin') != i or len(a['peers']) != nodes
                or report.get('sha256') != fingerprint({k:v for k,v in report.items() if k != 'sha256'})):
            raise ValueError('invalid Raptr admission report binding')
        counts['local_waits'] += counter(a, 'local_waits')
        frames = counter(a, 'per_peer_pending_frames')
        size = counter(a, 'per_peer_pending_bytes')
        for target, peer in enumerate(a['peers']):
            if not isinstance(peer, dict):
                raise ValueError('invalid Raptr peer admission report')
            for key in sums:
                counts[key] += counter(peer, key)
            for key in maxima:
                counts[key] = max(counts[key], counter(peer, key))
            if (peer['deferred'] != peer['resumed'] + peer['waiting_frames']
                    or not peer['waiting_frames'] <= peer['peak_frames'] <= frames
                    or not peer['waiting_bytes'] <= peer['peak_bytes'] <= size
                    or (i == target and any(peer[k] for k in (*sums, *maxima)))):
                raise ValueError('inconsistent Raptr peer admission report')
    return {'qs_batch_' + k:v for k,v in counts.items()}


def metrics(result, row):
    """Extract campaign metrics from an already verified local or remote result."""
    if result.get('status') in ('failed', 'interrupted', 'not_run'):
        return None  # Unverified partial cohorts must not become measurements.
    reduced = result.get('reduction', result)
    cohort = reduced.get('cohort')
    if not cohort:
        return None
    window = cohort['window']
    scheduled, admitted, completed = cohort['scheduled'], cohort.get('admitted'), cohort['completed']
    counts = [scheduled, completed] + ([] if admitted is None else [admitted])
    if (any(type(x) is not int or x < 0 for x in counts) or completed > scheduled
            or (admitted is not None and not completed <= admitted <= scheduled)
            or cohort.get('unfinished', scheduled - completed) != scheduled - completed):
        raise ValueError('inconsistent intended, admitted and completed populations')
    duration = row.get('duration_s')
    nodes = row['nodes']
    if duration is not None and (duration <= 0 or not math.isfinite(duration)):
        raise ValueError('positive measurement duration required')
    traffic = _traffic(result, row['protocol'])
    written = traffic['traffic_measurement_written_bytes']
    offered = _actual_offered(result, reduced, row['protocol'])
    if offered is not None and (type(offered) is not int or not (admitted or 0) <= offered <= scheduled):
        raise ValueError('inconsistent actual offered population')
    carry = cohort.get('warmup', {}).get('outputs_during_measurement', 0)
    if type(carry) is not int or not 0 <= carry <= cohort.get('warmup', {}).get('completed', 0):
        raise ValueError('invalid warmup output population')
    window_count = window.get('completion_count')
    data = {
        **(dict(carry_in_completion_count=carry, window_all_origin_tps=(window_count + carry) / duration)
           if result.get('warmup_us') and duration and window_count is not None else {}),
        'scheduled': scheduled, 'admitted': admitted, 'completed': completed,
        'unfinished': scheduled - completed, 'rejected': cohort.get('rejected'),
        'unadmitted': scheduled - admitted if admitted is not None else None,
        'admitted_unfinished': admitted - completed if admitted is not None else None,
        'offered_tps': row.get('rate'),
        'scheduled_tps': scheduled / duration if duration else None,
        'actual_offered': offered,
        'actual_offered_tps': offered / duration if offered is not None and duration else None,
        'admission_tps': window.get('admission_tps'),
        'goodput_tps': window.get('unique_completion_tps'),
        'measurement_completion_count': window.get('completion_count'),
        'measurement_admission_count': window.get('admission_count'),
        'origins_with_input': (sum(r['scheduled'] > 0 for r in cohort['origins'])
                               if cohort.get('origins') else None),
        'admission_fraction': admitted / scheduled if scheduled and admitted is not None else None,
        'completion_fraction': completed / scheduled if scheduled else None,
        'admitted_completion_fraction': completed / admitted if admitted else None,
        'pending_at_end': window.get('pending_at_end'),
        'stability': window.get('stability'),
        'endpoint_contract': cohort.get('endpoint_contract'),
        'traffic_mbps_per_replica': written * 8 / duration / nodes / 1e6
                                    if written is not None and duration and nodes else None,
        **traffic, **_gaps(result, reduced)}
    if row['protocol'] == 'raptr':
        data['transaction_authentication'] = reduced.get('transaction_authentication', 'fully_verified')
        data.update(_raptr_admission(result.get('replica_evidence', []), nodes))
    if 'replica_evidence_bytes' in result:
        drains = [campaign_traffic.count(o['drain_us']) for o in cohort['origins']]
        if len(drains) != nodes or not drains or max(drains) > 5_000_000:
            raise ValueError('invalid adaptive drain coverage')
        data.update(replica_evidence_bytes=campaign_traffic.count(result['replica_evidence_bytes']),
                    drain_max_ms=max(drains)/1000, drain_mean_ms=sum(drains)/nodes/1000,
                    drain_limit_origins=drains.count(5_000_000))
    archived = _archive_bytes(result, row['protocol'])
    if archived is not None:
        data['evidence_archive_bytes'] = archived
    for key in ('threshold_lanes_only','author_collected','use_fast_path','ordering_rbc','log_sampling'):
        if key in result:
            data[key]=result[key]
    if row['protocol'] == 'delugi' and result.get('compact_vote'):
        for name in ('compact_vote', 'compact_vote_role', 'compact_vote_proof_sha256'):
            data[name] = result[name]
        for name in ('requests', 'replies', 'accepted', 'pending'):
            data['descriptor_' + name] = sum(c[name] for c in result['descriptor_repair'].values())
    if row['protocol'] == 'delugi' and 'proposal_compression_stats' in result:
        data.update(proposal_compression=result['proposal_compression'],
                    proposal_compression_role=result['proposal_compression_role'])
        for boundary in ('measurement_window', 'whole_run'):
            counters = result['proposal_compression_stats'][boundary]
            for name in ('logical_bytes', 'wire_bytes', 'written_bytes'):
                data[f'proposal_{boundary}_{name}'] = counters[name]
    if row['protocol'] == 'commit-moonshot' and 'controls' in result:
        data['dissemination'] = result['controls'].get('dissemination', 'local')
        signed = [r['proposer_block_commit'] for r in result.get('origin_stages',[]) if 'proposer_block_commit' in r]
        if signed and (len(signed) == len(result['origin_stages']) or any(r['blocks'] for r in signed)):
            if len(signed) != len(result['origin_stages']):
                raise ValueError('incomplete proposer block counts')
            blocks = sum(r['blocks'] for r in signed)
            data['proposer_committed_blocks'] = blocks
            data['proposer_block_commit_mean_ms'] = sum(r['sum_us'] for r in signed)/blocks/1000 if blocks else None
    if 'signature_mode' in result:
        data['signature_mode'] = result['signature_mode']
        data['native_qc_binds_lane_tip_map'] = result.get('native_qc_binds_lane_tip_map')
        if 'qc_signer_identities_available' in result:
            data['qc_signer_identities_available'] = result['qc_signer_identities_available']
        if result.get('threshold_metrics'):
            data['threshold_public_sha256'] = result['threshold_public_sha256']
            for op, count in result['threshold_metrics']['totals'].items():
                data['threshold_' + op + '_lower_bound'] = count
    if result.get('uniform_proxy', {}).get('schema') == 1:
        proxy = result['uniform_proxy']
        data.update(active_directed_paths=proxy['active_directed_paths'],
                    proxy_min_forward_ms=proxy['min_forward_delay_us'] / 1000,
                    proxy_mean_forward_ms=proxy['mean_forward_delay_us'] / 1000,
                    proxy_report_sha256=proxy['report_sha256'])
    for label, name in ENDPOINTS.items():
        endpoint = cohort.get(name) or {}
        data[f'{label}_latency_population'] = endpoint.get('population')
        data[f'{label}_latency_completed'] = endpoint.get('completed')
        for q in QUANTILES:
            sample = endpoint.get(q) or {}
            value = sample.get('value_ms')
            status = sample.get('status', 'observed' if value is not None else 'unavailable')
            if status != 'observed':
                value = None
            data[f'{label}_{q}_ms'] = value
            data[f'{label}_{q}_status'] = status
            data[f'{label}_{q}_lower_bound_ms'] = sample.get('lower_bound_ms')
            if label == 'admission':
                data[f'{q}_ms'] = value
                data[f'{q}_status'] = status
    if 'trial_vcpus' in row and result.get('status') in SUCCESS:
        import cpu_pilot
        data.update(cpu_pilot.metrics(result))
    if 'tcp_window' in result:
        import tcp_window
        data.update(tcp_window.metrics(result['tcp_window']))
    return data


def _sha(text):
    return isinstance(text, str) and len(text) == 64 and all(c in '0123456789abcdef' for c in text)


def build_digest(state, protocol):
    bindings = state['identity'].get('bindings', {})
    artifacts = bindings.get('artifacts', bindings)
    role = 'common' if protocol in ('raptr', 'delugi') else protocol
    archive = artifacts.get(role, {}).get('archive', {})
    if not _sha(archive.get('sha256')):
        raise ValueError('missing unified build binding for ' + role)
    return archive['sha256']


def _variant(row, options=None):
    """Resolve a publication label from observed controls, or the planned arm."""
    p = row.get('protocol', '')
    planned = options is not None
    options = options or {}
    if p == 'simpleit-dispersed':
        return p, 'Simple-IT Dispersed (native)'
    if p == 'simpleit-mempool':
        mode = row.get('signature_mode')
        if mode is None and planned:
            from baselines.simpleit_remote import profile
            mode = profile(options)['signature_mode']
        if row.get('author_collected') or mode == 'simpleit-mempool-author-v1':
            if mode not in (None, 'simpleit-mempool-author-v1') or row.get('threshold_lanes_only') is False:
                raise ValueError('inconsistent author-collected signature scope')
            return 'simpleit-mempool-author-v1', 'Simple-IT Mempool + author-collected lane BLS'
        if mode == 'native':
            return p + '-native', 'Simple-IT Mempool (native)'
        if mode:
            lanes = row.get('threshold_lanes_only', options.get('threshold_lanes_only', planned))
            scope = 'lane' if lanes else 'lane and ordering'
            return mode + ('-lanes' if lanes else '-full'), f'Simple-IT Mempool + {scope} BLS'
    elif p == 'commit-moonshot':
        kind = row.get('dissemination', options.get('dissemination', 'local' if planned else None))
        if kind:
            text = {'local': ' (local)', 'shared': ' (shared inline forwarding)',
                    'simpleit': ' + Simple-IT threshold lanes (hybrid)'}
            if kind not in text:
                raise ValueError('unknown Moonshot dissemination')
            return p + '-' + kind, 'Commit Moonshot' + text[kind]
    elif p in ('autobahn', 'autobahn-blips'):
        from baselines import autobahn_threshold as auth
        mode = row.get('signature_mode')
        if mode is None and planned:
            mode = auth.mode(options.get('threshold_signatures', False))
        fast = row.get('use_fast_path', options.get('use_fast_path', True if planned else None))
        if mode is not None or fast is not None:
            name = 'Autobahn' if p == 'autobahn' else 'Autobahn-BLIP'
            mode = mode or 'unspecified'
            path = {True: 'on', False: 'off', None: 'unspecified'}[fast]
            label = 'Ed25519' if mode == 'ed25519' else mode
            return f'{p}-{mode}-fast-{path}', f'{name} ({label}, fast-path {path})'
    elif p == 'raptr':
        mode = row.get('transaction_authentication', options.get('transaction_authentication', 'fully_verified'))
        if planned and mode != options.get('transaction_authentication', 'fully_verified'):
            raise ValueError('Raptr profile differs from plan')
        if mode == 'consensus_only':
            return 'raptr-consensus-only', 'Raptr (manifest-authorized clients)'
        if mode != 'fully_verified':
            raise ValueError('unknown Raptr transaction authentication profile')
        return p, 'Raptr'
    elif p in ('delugi', 'mysticeti-c'):
        return p, {'delugi':'Delugi', 'mysticeti-c':'Mysticeti-C'}[p]
    return p + '-unspecified', p + ' (unspecified)'


def profile_fields(row, options=None):
    ident, label = _variant({**row, **(row.get('metrics') or {})}, options)
    return {'profile_id': ident, 'profile_label': label}


def profile_id(row):
    return row.get('profile_id') or profile_fields(row)['profile_id']


def profile_label(row):
    return row.get('profile_label') or profile_fields(row)['profile_label']


def trial_rows(state, plan=None):
    """Flatten both compact campaign state and previously exported Fabric rows."""
    plan = plan or {}
    config = plan.get('config', {})
    cells = {t['id']: t for t in plan.get('trials', [])}
    defaults = ('trial_id', 'protocol', 'nodes', 'case', 'phase', 'rate', 'repeat', 'duration_s', 'status')
    rows = []
    for raw in state['rows']:
        cell = cells.get(raw.get('trial_id'), {})
        row = {k: raw.get(k) for k in defaults}
        row.update({k: v for k, v in raw.items() if k not in ('result', 'metrics')})
        row.update(raw.get('metrics') or {})
        selected = config.get('protocol_options', {}).get(row['protocol'])
        resolved = profile_fields(row, selected)
        if ('profile_id' in row and selected is not None and
                (row['profile_id'] != resolved['profile_id'] or row.get('profile_label') != resolved['profile_label'])):
            raise ValueError('saved profile label differs from the trial controls')
        if selected is not None or 'profile_id' not in row:
            row.update(resolved)
        if row.get('host_vcpus') == 8 and row['status'] in SUCCESS:
            if 'identity' in state:
                digest = build_digest(state, row['protocol'])
                if row.get('build_binding_sha256', digest) != digest:
                    raise ValueError('trial build binding differs from campaign')
                row['build_binding_sha256'] = digest
            elif not _sha(row.get('build_binding_sha256')):
                raise ValueError('missing archived build binding')
        # Both counts cover the same intended-arrival cohort.
        if (config.get('duration', {}).get('warmup_s') is not None
                and row.get('measurement_completion_count') is not None
                and row.get('completed') is not None):
            row['drain_completion_count'] = row['completed'] - row['measurement_completion_count']
        if raw.get('result'):
            row['result_sha256'] = raw['result'].get('sha256')
        if row['repeat'] is None:
            row['repeat'] = cell.get('repeat')
        if cell and cell.get('trial_vcpus') != row.get('trial_vcpus'):
            raise ValueError('trial CPU allocation differs from plan')
        policy = cell.get('tcp_window', config.get('tcp_window') if 'schedule' in config else None)
        if policy is not None:
            if 'tcp_window' in row and row['tcp_window'] != policy:
                raise ValueError('trial TCP window differs from plan')
            row['tcp_window'] = policy
        if not row['phase']:
            row['phase'] = cell.get('phase') or ('coarse' if row['case'] == 'healthy' else 'fault')
        if not row['duration_s']:
            row['duration_s'] = config.get('duration', {}).get('measure_s', state.get('measurement_duration_s'))
        if row.get('traffic_mbps_per_replica') is None and row['duration_s'] and row['nodes']:
            written = row.get('traffic_measurement_written_bytes')
            if written is not None:
                row['traffic_mbps_per_replica'] = written * 8 / row['duration_s'] / row['nodes'] / 1e6
        for q in QUANTILES:
            for field in ('ms', 'status', 'lower_bound_ms'):
                key = f'{q}_{field}'
                if key in row:
                    row.setdefault('admission_' + key, row[key])
        rows.append(row)
    return rows


def tcp_label(row):
    """Describe a scheduled treatment even if no socket evidence was collected."""
    if 'tcp_window' not in row:
        return ''
    return {False: 'TCP decay', True: 'TCP retain', None: 'TCP inherit'}[row['tcp_window']['retain_after_idle']]


def treatment_label(row):
    cpu = f"{row['trial_vcpus']} vCPU" if 'trial_vcpus' in row else ''
    return ' / '.join(x for x in (cpu, tcp_label(row)) if x)


def series_key(row):
    """Separate explicit treatments. Legacy campaigns have a single series per protocol."""
    key = row['protocol'], tcp_label(row), row.get('tcp_window', {}).get('sample_ms')
    return (*key, row.get('trial_vcpus', 0), profile_id(row), profile_label(row))


def grouped(rows):
    """Median and range of repeat-level metrics, with strict latency coverage.

    A censored repeat contributes its lower bound to a lower bound on the
    median. Any unavailable repeat withholds that endpoint from the curve.
    Failed and unrun attempts are counted separately from measured repeats.
    """
    groups = defaultdict(list)
    # A multi-rate line is a single treatment even when no rate was repeated.
    controls = {}
    delugi_encodings = {}
    dimensions = ('nodes', 'case', 'protocol', 'rate')
    unbound = {}
    for row in rows:
        if 'profile_id' not in row and row['protocol'].startswith('autobahn'):
            # A legacy table may have no plan to distinguish mixed controls.
            base = row['nodes'], row['case'], row['protocol'], treatment_label(row)
            if unbound.setdefault(base, profile_id(row)) != profile_id(row):
                raise ValueError('cannot pool unbound Autobahn variants')
        if ('profile_id' in row and row['protocol'] == 'commit-moonshot' and 'dissemination' in row
                and profile_fields(row)['profile_id'] != row['profile_id']):
            raise ValueError('saved profile differs from Moonshot dissemination')
        if (row['protocol'] == 'raptr' and 'transaction_authentication' in row
                and profile_id(row) != profile_fields(row)['profile_id']):
            raise ValueError('saved profile differs from Raptr authentication')
        curve = row['nodes'], row['case'], series_key(row)
        if row['status'] in SUCCESS:
            if row['protocol'] == 'delugi':
                encoding = row.get('proposal_compression', 'off'), row.get('compact_vote', False)
                if delugi_encodings.setdefault(curve, encoding) != encoding:
                    raise ValueError('cannot pool different Delugi proposal or VOTE encodings across rates')
            spec = tuple(row.get(k) for k in ('profile_sha256','build_binding_sha256',
                'warmup_s','host_vcpus','dissemination','qs_poll_ms','heavy_trace'))
            if controls.setdefault(curve, spec) != spec:
                raise ValueError('cannot draw a curve across different builds or workload profiles')
        groups[(*curve, row['rate'])].append(row)
    output = []
    for key in sorted(groups, key=lambda k: (*k[:3], k[3] or 0)):
        attempts = groups[key]
        measured = [r for r in attempts if r['status'] in SUCCESS and r.get('goodput_tps') is not None]
        item = {k: attempts[0][k] for k in dimensions}
        item.update(profile_id=profile_id(attempts[0]), profile_label=profile_label(attempts[0]))
        if 'trial_vcpus' in attempts[0]:
            item['trial_vcpus'] = attempts[0]['trial_vcpus']
        if 'tcp_window' in attempts[0]:
            item['tcp_window'] = policy = attempts[0]['tcp_window']
            retain = policy['retain_after_idle']
            for r in measured:
                if ((retain is not None and r.get('tcp_retain_after_idle', retain) != retain)
                        or r.get('tcp_sample_ms', policy['sample_ms']) != policy['sample_ms']):
                    raise ValueError('measured TCP settings differ from trial policy')
        modes = {r.get('signature_mode', 'ed25519') for r in measured}
        if len(modes) > 1:
            raise ValueError('cannot pool trials with different signature modes')
        if any('signature_mode' in r for r in measured):
            item['signature_mode'] = next(iter(modes))
        for field in ('warmup_s','dissemination','transaction_authentication','profile_sha256','build_binding_sha256',
                      'qs_poll_ms','heavy_trace','host_vcpus',
                      'threshold_lanes_only','author_collected','use_fast_path','ordering_rbc',
                      'proposal_compression','proposal_compression_role',
                      'compact_vote','compact_vote_role','compact_vote_proof_sha256'):
            if any(field in r for r in measured):
                policies = {r.get(field) for r in measured}
                if len(policies) != 1:
                    raise ValueError(f'cannot pool trials with different {field} controls')
                item[field] = next(iter(policies))
        if 'proposal_compression' in item:
            for boundary in ('measurement_window', 'whole_run'):
                for name in ('logical_bytes', 'wire_bytes', 'written_bytes'):
                    metric = f'proposal_{boundary}_{name}'
                    _range(item, metric, [r.get(metric) for r in measured])
        item.update(phase=attempts[0]['phase'], trials=len(attempts), measured_trials=len(measured),
                    failed_trials=sum(r['status'] in ('failed', 'interrupted') for r in attempts),
                    unrun_trials=sum(r['status'] == 'not_run' for r in attempts),
                    partial_cohorts=sum((r.get('completed') or 0) < (r.get('scheduled') or 0) for r in measured))
        for name in ('scheduled_tps', 'actual_offered_tps', 'admission_tps', 'goodput_tps', 'window_all_origin_tps',
                     'admission_fraction', 'completion_fraction', 'admitted_completion_fraction',
                     'traffic_mbps_per_replica', 'max_origin_output_gap_ms', 'max_inter_output_ms',
                     'latest_first_output_ms', 'max_matched_repair_ms', 'max_first_postresume_qc_ms'):
            _range(item, name, [r.get(name) for r in measured])
        for label in ENDPOINTS:
            for q in QUANTILES:
                prefix = f'{label}_{q}'
                observed, lower = [], []
                for row in measured:
                    value = row.get(prefix + '_ms')
                    if row.get(prefix + '_status', 'observed') == 'observed' and value is not None:
                        observed.append(value)
                    elif row.get(prefix + '_status') == 'censored':
                        lower.append(row.get(prefix + '_lower_bound_ms'))
                item[prefix + '_censored'] = len(lower)
                item[prefix + '_observed'] = len(observed)
                exact = len(observed) == len(measured)
                _range(item, prefix + '_ms', observed if exact else [])
                bounded = lower and None not in lower and len(observed) + len(lower) == len(measured)
                item[prefix + '_lower_bound_ms'] = median(observed + lower) if bounded else None
        output.append(item)
    return output


def _range(item, name, values):
    if any(v is not None and (type(v) not in (float, int) or not math.isfinite(v) or v < 0) for v in values):
        raise ValueError(f'invalid sweep measurement for {name}')
    valid = values and None not in values
    item[name] = median(values) if valid else None
    item[name + '_min'] = min(values) if valid else None
    item[name + '_max'] = max(values) if valid else None


def _csv(path, rows):
    fields = list(dict.fromkeys(k for row in rows for k in row))
    with path.open('w', newline='', encoding='utf-8') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: json.dumps(v, allow_nan=False, separators=(',', ':'))
                             if isinstance(v, (dict, list)) else v for k, v in row.items()})


def export_reports(state, directory, *, plan=None):
    """Write raw repeat and grouped tables without re-executing any trials."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    rows = trial_rows(state, plan)
    by_rate = grouped(rows)
    report = {k: state[k] for k in ('status', 'source', 'parameters', 'measurement_duration_s',
                                    'drain_s', 'refinements', 'refinement_admissions', 'synthetic', 'comparison_eligible',
                                    'bandwidth_checks') if k in state}
    if plan:
        duration = plan['config']['duration']
        report.setdefault('measurement_duration_s', duration['measure_s'])
        report.setdefault('drain_s', duration['drain_s'])
        report.setdefault('parameters', {'nodes': plan['config'].get('committees'),
                                         'tx_bytes': plan['config'].get('useful_transaction_bytes'),
                                         'Delta_ms': plan['config'].get('timing', {}).get('Delta_ms')})
    report.update(schema=1, plan_sha256=(plan or {}).get('plan_sha256', state.get('plan_sha256')),
                  rows=rows, by_rate=by_rate,
                  aggregation='Median and range across measured repeats. A censored percentile contributes only to a lower bound. No pooled quantiles.',
                  endpoints=ENDPOINTS,
                  throughput='window_all_origin_tps includes warmup outputs arriving during measurement. goodput_tps excludes carry-in in warmed trials. Neither includes drain.',
                  latency_cohort='Scheduled during measurement, including drain completions and censored admissions.',
                  output_gap='Longest duration without own-origin output across origin-local measurement windows, including both edges. It also reflects sparse input.',
                  traffic='Measured sender writes divided by the declared window and committee size. See per-trial counter boundaries.')
    if plan and state.get('source') == 'uniform-loopback-v1':
        network = plan['config']['network']
        report['parameters'].update(network_modes=['uniform-loopback'],
            added_delay_ms=network['added_one_way_delay_ms'], egress_mbps=network['validator_egress_mbps'])
    _csv(directory / 'summary.csv', rows)
    _csv(directory / 'by-rate.csv', by_rate)
    (directory / 'summary.json').write_text(json.dumps(report, indent=2, allow_nan=False) + '\n')
    return {'csv': str(directory / 'summary.csv'), 'summary': str(directory / 'summary.json'),
            'by_rate_csv': str(directory / 'by-rate.csv'), 'trials': len(rows), 'groups': len(by_rate)}

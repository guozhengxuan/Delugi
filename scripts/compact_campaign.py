"""Strict, offline contract for the author-selected one-minute campaign.

The plan describes workloads and source identities. It is not a qualification
receipt, and never imports an SDK, contacts hosts, or provisions resources.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import random

import spec_provenance

KIND = 'delugi-compact-campaign-v1'
PROTOCOLS = ('delugi', 'raptr', 'simpleit-mempool', 'simpleit-dispersed', 'autobahn', 'mysticeti-c')
ALL_PROTOCOLS = (*PROTOCOLS, 'autobahn-blips', 'commit-moonshot')
COMMITTEE_RANGE = range(4, 51)
# Process and key-generation limits, independent of whether a workload
# selects the reviewed recovery specification for fifty validators.
SHARED_COMMITTEES = (*range(4, 32, 3), 50)
MOONSHOT_COMMITTEES = (*range(4, 50, 3), 50)


def committee_sizes(protocol):
    if protocol in ('delugi', 'raptr'):
        return SHARED_COMMITTEES
    if protocol == 'commit-moonshot':
        return MOONSHOT_COMMITTEES
    if protocol in ('autobahn', 'autobahn-blips', 'simpleit-mempool', 'simpleit-dispersed', 'mysticeti-c'):
        return COMMITTEE_RANGE
    raise ValueError(f'unknown committee profile {protocol!r}')


UPSTREAMS = {
    'delugi': None,
    'raptr': ('https://github.com/aptos-labs/aptos-core.git', 'a4c98047cf8aeae3571168d02fb7e343140d2948'),
    'simpleit-mempool': ('https://github.com/qyu100/Simple-IT.git', 'e9235246880486439265cf86f13fae0ed99e62c0'),
    'simpleit-dispersed': ('https://github.com/qyu100/Simple-IT.git', 'ad8935a9e989bdfd113a8c136f9b5d0011038931'),
    'autobahn': ('https://github.com/neilgiri/autobahn-artifact.git', '6d77e0307e9dc09cc8def2c846a20523646ab4de'),
    'autobahn-blips': ('https://github.com/neilgiri/autobahn-artifact.git', '9e8ab2f79ab1c4509620347bcd122c878981168d'),
    'commit-moonshot': ('https://doi.org/10.1109/DSN58291.2024.00052',
                        'sha256:40c25d4f716344dd0a2d49a13d4443785437b101f0c49f79a88e6cc1c51ef1a3'),
    'mysticeti-c': ('https://github.com/asonnino/mysticeti.git', '96fd83154bb5e168def9a81ee8f3e90e94e46a2e'),
}
FIELDS = {'schema', 'kind', 'protocols', 'committees', 'useful_transaction_bytes',
          'total_honest_input_tps', 'duration', 'network', 'timing', 'batching',
          'proposal_budget', 'repeats', 'supplemental_points_or_reruns_per_curve',
          'seed', 'fault_cases', 'specification', 'protocol_options'}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def fields(value, required, label):
    if not isinstance(value, dict) or set(value) != set(required):
        raise ValueError(f'{label} requires exactly {sorted(required)}')


def integer(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f'{label} must be an integer in {low}..{high}')
    return value


def tcp_window(value):
    """Linux network namespace control, independent of native transport options."""
    fields(value, ('retain_after_idle', 'sample_ms'), 'tcp_window')
    retain, interval = value['retain_after_idle'], value['sample_ms']
    if retain is not None and type(retain) is not bool:
        raise ValueError('retain_after_idle must be true, false or null')
    if integer(interval, 0, 5000, 'TCP sample_ms') and interval < 20:
        raise ValueError('TCP sample_ms must be 0 or 20..5000')
    return dict(value)


def _validate_schedule(config):
    """An explicit schedule replaces the coarse grid, including its order."""
    schedule = config['schedule']
    if not isinstance(schedule, list) or not schedule:
        raise ValueError('schedule requires a nonempty ordered list of trials')
    if (len(config['committees']) != 1 or config['repeats'] != 1 or config['fault_cases']
            or config.get('fault_input_tps') is not None
            or config['supplemental_points_or_reruns_per_curve']):
        raise ValueError('schedule requires one committee, healthy only and one run')
    if 'refinement' in config and (config['refinement'].get('scope') != 'protocol'
            or any(not isinstance(e, dict) or set(e) != {'protocol', 'rate'} for e in schedule)):
        raise ValueError('schedule refinement requires protocol scope and fixed CPU and TCP settings')
    if publication_schedule(config):
        from robustness.wan import validate_publications
        validate_publications(config)
        return
    paired = any(isinstance(e, dict) and 'trial_vcpus' in e for e in schedule)
    if paired:
        if (config.get('host_vcpus') != 8 or config['committees'] != [31]
                or len(schedule) % 2 or config['duration']['drain_s'] != 5):
            raise ValueError('CPU pairs require dedicated 8-vCPU hosts, 31 replicas and 5s adaptive drain')
        for i in range(0, len(schedule), 2):
            a, b = schedule[i:i+2]
            for arm in (a, b):
                fields(arm, ('protocol', 'rate', 'trial_vcpus'), 'CPU arm')
                if type(arm['trial_vcpus']) is not int or arm['trial_vcpus'] not in (4, 8):
                    raise ValueError('trial_vcpus must be 4 or 8')
            if (a['protocol'] != b['protocol'] or a['rate'] != b['rate']
                    or a['trial_vcpus'] == b['trial_vcpus']):
                raise ValueError('expected adjacent 4 and 8 vCPU arms with the same protocol and rate')
        for protocol in config['protocols']:
            opts = config['protocol_options'][protocol]
            if protocol == 'raptr':
                if not opts.get('latency_trace'):
                    raise ValueError('CPU pilot requires Raptr role tracing')
            elif protocol in ('simpleit-mempool','autobahn'):
                if (opts.get('threshold_signatures') is not True or opts.get('use_fast_path') is not False
                        or (protocol == 'simpleit-mempool' and opts.get('threshold_lanes_only') is not True)):
                    raise ValueError('CPU pilot requires threshold lanes and fast path disabled')
            else:
                raise ValueError('protocol has no CPU pilot instrumentation')
    seen = {}
    for entry in schedule:
        if not isinstance(entry, dict) or set(entry) not in (
                {'protocol', 'rate'}, {'protocol', 'rate', 'tcp_window'}, {'protocol', 'rate', 'trial_vcpus'}):
            raise ValueError('each schedule entry requires protocol, rate and optional tcp_window')
        protocol, rate = entry['protocol'], entry['rate']
        if (protocol not in config['protocols'] or type(rate) is not int
                or rate not in config['total_honest_input_tps']):
            raise ValueError('schedule protocol or rate outside the requested selection')
        policy = tcp_window(entry['tcp_window']) if 'tcp_window' in entry else {}
        pair = protocol, rate, entry.get('trial_vcpus')
        if pair in seen:
            # Only a matched off/on comparison can occupy the same cell twice.
            previous = seen[pair]
            if (not previous or {previous.get('retain_after_idle'), policy.get('retain_after_idle')}
                    != {False, True} or previous['sample_ms'] != policy['sample_ms']):
                raise ValueError('repeated schedule cell requires explicit TCP off/on with equal sample_ms')
            seen[pair] = None
        else:
            seen[pair] = policy
    if ({p for p, _, _ in seen} != set(config['protocols'])
            or {r for _, r, _ in seen} != set(config['total_honest_input_tps'])):
        raise ValueError('schedule must cover every selected protocol and rate')


def publication_schedule(config):
    return any(isinstance(e, dict) and 'publication_test' in e for e in config.get('schedule', ()))


def _scheduled_trial(entry, nodes):
    trial = {'protocol': entry['protocol'], 'nodes': nodes, 'case': 'healthy',
             'total_honest_input_tps': entry['rate'], 'repeat': 0}
    if 'trial_vcpus' in entry:
        trial['trial_vcpus'] = entry['trial_vcpus']
    if 'tcp_window' in entry:
        trial['tcp_window'] = tcp_window(entry['tcp_window'])
    if 'publication_test' in entry:
        trial['publication_test'] = copy.deepcopy(entry['publication_test'])
    return trial


def _identify_trial(trial, ordinal):
    ordered = dict(trial, ordinal=ordinal)
    return dict(ordered, id=digest(ordered)[:24])


def trial_config(config, trial):
    """Resolve an ordered trial's network or CPU policy without changing later trials."""
    if 'schedule' not in config:
        return config
    if trial.get('phase') == 'refined' and config.get('refinement', {}).get('scope') == 'protocol':
        # Supplemental IDs and rates are authenticated against the decision
        # during dispatch and replay. The coarse schedule cannot set overrides.
        fields(trial, ('protocol', 'case', 'total_honest_input_tps', 'repeat', 'phase', 'nodes', 'id'),
               'refined trial')
        return config
    schedule = config['schedule']
    ordinal = integer(trial.get('ordinal'), 0, len(schedule) - 1, 'schedule ordinal')
    expected = _identify_trial(_scheduled_trial(schedule[ordinal], config['committees'][0]), ordinal)
    if digest(trial) != digest(expected):
        raise ValueError('trial differs from the explicit schedule')
    if 'trial_vcpus' in expected:
        return dict(config, affinity_trial=expected)
    if 'publication_test' in expected:
        return dict(config, publication_trial=expected)
    return dict(config, tcp_window=expected['tcp_window']) if 'tcp_window' in expected else config


def validate(config, *, local_only_protocols=(), local_only_cases=()):
    if not isinstance(config, dict) or set(config)-FIELDS-{'shared_transport','fault_input_tps','refinement','tcp_window','schedule','host_vcpus','controller_version','silent_window'} or FIELDS-set(config):
        raise ValueError('campaign has missing or unknown fields')
    if 'controller_version' in config:
        integer(config['controller_version'], 2, 2, 'controller version')
    if 'host_vcpus' in config:
        integer(config['host_vcpus'], 8, 8, 'dedicated host vCPUs')
    if 'tcp_window' in config:
        tcp_window(config['tcp_window'])
    from evaluation_parameters import transport
    transport(config.get('shared_transport', {}))
    if config['schema'] != 1 or type(config['schema']) is not int or config['kind'] != KIND:
        raise ValueError('unsupported compact campaign schema/kind')
    protocols = config['protocols']
    if (not isinstance(protocols, list) or not protocols or
            any(not isinstance(p, str) or p not in (*ALL_PROTOCOLS, *local_only_protocols) for p in protocols) or
            len(set(protocols)) != len(protocols)):
        raise ValueError('choose distinct principal protocol implementations')
    committees = config['committees']
    if (not isinstance(committees, list) or not committees or
            any(type(n) is not int or n not in COMMITTEE_RANGE for n in committees) or
            len(set(committees)) != len(committees)):
        raise ValueError('committee sizes must be distinct integers in 4..50')
    for protocol in protocols:
        if protocol not in ALL_PROTOCOLS:
            continue  # Caller supplies and validates its own local-only adapters.
        supported = committee_sizes(protocol)
        for n in committees:
            if n not in supported:
                raise ValueError(f'{protocol} does not support n={n}. Choose a 3f+1 committee '
                                 f'up to {supported[-2]} or the n=50 profile')
    rates = config['total_honest_input_tps']
    if not isinstance(rates, list) or not rates:
        raise ValueError('choose at least one input rate')
    # Other adapters retain their original tested native population envelope.
    cap = 500_000 if set(config['protocols']) <= {
        'delugi', 'raptr', 'simpleit-mempool', 'commit-moonshot', 'autobahn', 'mysticeti-c'
    } else 80_000
    for rate in rates:
        integer(rate, 1, cap, 'total honest tx/s')
    if rates != sorted(set(rates)):
        raise ValueError('load rates must be unique and increasing')
    integer(config['useful_transaction_bytes'], 1, 4096, 'useful transaction bytes')
    fields(config['duration'], ('warmup_s', 'measure_s', 'drain_s'), 'duration')
    for key, value in config['duration'].items():
        integer(value, 0, 60, key)
    duration = config['duration']
    warmup = duration['warmup_s']
    if 'controller_version' not in config and config.get('host_vcpus') == 8 and (
            config.get('tcp_window', {}).get('retain_after_idle') is not True
            or config.get('shared_transport', {}).get('preconnect') is not True
            or not 10 <= warmup <= 15 or duration['measure_s'] != 30
            or any(n not in (31, 50) for n in committees)):
        raise ValueError('eight-vCPU healthy profiles require 31 or 50, TCP retain, preconnect, 10–15s warmup and 30s measurement')
    if (not 1 <= duration['measure_s'] <= 60-warmup or duration['drain_s'] > 15):
        raise ValueError('finite load including warmup must fit 60s, with at most 15s drain')
    if warmup:
        import adaptive_drain
        if (config['fault_cases'] or duration['drain_s'] != 5
                or not set(protocols) <= adaptive_drain.PROTOCOLS):
            raise ValueError('warmup needs healthy replica-local verification and five-second drain')
    integer(config['repeats'], 1, 10, 'repeats')
    if config.get('fault_input_tps') is not None:
        integer(config['fault_input_tps'],1,cap,'fixed fault input rate')
    integer(config['supplemental_points_or_reruns_per_curve'], 0, 2, 'supplemental allowance')
    if 'refinement' in config:
        from load_refinement import settings
        settings(config)
    integer(config['seed'], 0, 2**32 - 1, 'seed')
    fields(config['network'], ('added_one_way_delay_ms', 'validator_egress_mbps'), 'network')
    integer(config['network']['added_one_way_delay_ms'], 0, 1000, 'added one-way delay')
    integer(config['network']['validator_egress_mbps'], 1, 1000, 'aggregate validator egress')
    fields(config['timing'], ('Delta_ms', 'mapping'), 'timing')
    integer(config['timing']['Delta_ms'], 1, 60_000, 'Delta')
    if config['timing']['mapping'] != 'native_reviewed':
        raise ValueError('native timeout relationships must be retained')
    fields(config['batching'], ('useful_bytes_target', 'max_wait_ms'), 'batching')
    if config['batching']['useful_bytes_target'] is not None:
        integer(config['batching']['useful_bytes_target'], 1, 16*1024**2, 'batch useful bytes')
    if config['batching']['max_wait_ms'] is not None:
        integer(config['batching']['max_wait_ms'], 1, 60_000, 'batch maximum wait')
    fields(config['proposal_budget'], ('useful_bytes', 'max_payload_refs'), 'proposal budget')
    if config['proposal_budget']['useful_bytes'] is not None:
        integer(config['proposal_budget']['useful_bytes'], 1, 64*1024**2, 'proposal useful bytes')
    if config['proposal_budget']['max_payload_refs'] is not None:
        integer(config['proposal_budget']['max_payload_refs'], 1, 4096, 'proposal references')
    faults = config['fault_cases']
    if (not isinstance(faults, list) or any(not isinstance(f, str) or f not in
            ('missing-data', 'silent-first-leader', *local_only_cases) for f in faults) or len(set(faults)) != len(faults)):
        raise ValueError('compact campaign permits the two selected fault cases')
    fields(config['specification'], ('manifest', 'paper_repository'), 'specification')
    if any(not isinstance(v, str) or not v for v in config['specification'].values()):
        raise ValueError('select explicit specification manifest and source tree')
    # Protocol options are opaque to the campaign, but must belong to a selected
    # adapter. Its resolve step must reject unsupported names or ineffective knobs.
    if (not isinstance(config['protocol_options'], dict) or
            set(config['protocol_options']) != set(protocols) or
            any(not isinstance(v, dict) for v in config['protocol_options'].values())):
        raise ValueError('protocol options must match the selected adapters')
    if 'schedule' in config:
        _validate_schedule(config)
    if 'silent_window' in config:
        from robustness.wan import validate_silence
        validate_silence(config)
    return config


def origin_plan(rate, duration_us, members, honest_origins):
    """Compact exact integer allocation, matching shared_mempool::RatePlan."""
    integer(rate, 0, 500_000, 'total honest tx/s')
    integer(duration_us, 1, 60_000_000, 'duration us')
    integer(members, 4, 50, 'members')
    if (not isinstance(honest_origins, list) or not honest_origins or
            any(type(i) is not int or not 0 <= i < members for i in honest_origins) or
            honest_origins != sorted(set(honest_origins))):
        raise ValueError('explicit ordered distinct honest origins required')
    total, k = rate * duration_us // 1_000_000, len(honest_origins)
    return {'rate_tps': rate, 'duration_us': duration_us, 'members': members,
            'honest_origins': list(honest_origins), 'total_requests': total,
            'counts': [0 if i not in honest_origins else max(0, (total + k - 1 - honest_origins.index(i)) // k)
                       for i in range(members)],
            'schedule': 'floor((sequence*honest_origin_count+origin_rank)*1000000/rate_tps)'}


def arrival_offset_us(plan, origin, sequence):
    """Exact intended time; independent of batching, admission and completion."""
    if (type(origin) is not int or origin not in plan['honest_origins'] or
            type(sequence) is not int or not 0 <= sequence < plan['counts'][origin]):
        raise ValueError('request is outside the selected honest-origin population')
    ordinal=sequence*len(plan['honest_origins'])+plan['honest_origins'].index(origin)
    return ordinal*1_000_000//plan['rate_tps']


def delugi_ordering_mode(options, committees):
    spec_provenance.compression_options(options.get('proposal_compression', 'off'))
    mode = options.get('ordering_mode', spec_provenance.PAPER_ORDERING_MODE)
    spec_provenance.compact_vote_profile(options.get('compact_vote', False), mode)
    if mode not in ('canonical', 'cutoff_paced', *spec_provenance.RECOVERY_MODES):
        raise ValueError('unsupported Delugi campaign ordering mode')
    from evaluation_parameters import transport
    overrides = transport(options.get('transport', {}))
    for n in committees:
        spec_provenance.validate_recovery_committee(n, mode, options.get('resource_profile'), overrides)
    return mode


def delugi_compact_vote(resolved):
    options = resolved['requested']['protocol_options']['delugi']
    effective = resolved['effective']
    selected = spec_provenance.compact_vote_profile(
        options.get('compact_vote', False), effective['ordering_mode'])
    keys = ('compact_vote', 'compact_vote_role', 'compact_vote_proof_sha256')
    if (selected != {k: effective[k] for k in keys if k in effective}
            or bool(selected) != (effective.get('evaluation_role') == 'experimental_compact_vote')):
        raise ValueError('Delugi compact_vote disagrees with requested profile')
    return bool(selected)


def delugi_compression(resolved):
    """Prevent a requested wire experiment from being silently dropped or added."""
    options = resolved['requested']['protocol_options']['delugi']
    selected = spec_provenance.compression_profile(options.get('proposal_compression', 'off'))
    effective = resolved['effective']
    actual = {k: effective[k] for k in ('proposal_compression', 'proposal_compression_role') if k in effective}
    if selected != actual:
        raise ValueError('Delugi proposal compression disagrees with requested profile')
    return selected.get('proposal_compression', 'off')


def create_plan(config, *, root=spec_provenance.ROOT):
    config = copy.deepcopy(validate(config))
    root = Path(root).resolve()
    spec = config['specification']
    path, raw, manifest, repository, verified = spec_provenance.validate_spec(
        root / spec['manifest'], root / spec['paper_repository'])
    if 'delugi' in config['protocols']:
        mode = delugi_ordering_mode(config['protocol_options']['delugi'], config['committees'])
        config['protocol_options']['delugi']['ordering_mode'] = mode
        if 'wire_profile' in manifest or mode in spec_provenance.RECOVERY_MODES:
            for n in config['committees']:
                spec_provenance.validate_ordering_spec(
                    manifest, mode, nodes=n, manifest_sha256=hashlib.sha256(raw).hexdigest())
                options = config['protocol_options']['delugi']
                spec_provenance.validate_recovery_committee(
                    n, mode, options.get('resource_profile'),
                    {**config.get('shared_transport', {}), **options.get('transport', {})})
    trials = []
    rng = random.Random(config['seed'])
    # Interleave protocols at each common load; all use a fresh store and one
    # complete window. Fault load selection awaits accepted healthy results.
    for n in config['committees']:
        if 'schedule' in config:
            trials.extend(_scheduled_trial(entry, n) for entry in config['schedule'])
            continue
        for rate in config['total_honest_input_tps']:
            protocols = list(config['protocols']); rng.shuffle(protocols)
            for protocol in protocols:
                trials.append({'protocol': protocol, 'nodes': n, 'case': 'healthy',
                               'total_honest_input_tps': rate, 'repeat': 0})
        for case in config['fault_cases']:
            protocols = list(config['protocols']); rng.shuffle(protocols)
            for protocol in protocols:
                trials.append({'protocol': protocol, 'nodes': n, 'case': case,
                               'total_honest_input_tps': config.get('fault_input_tps'), 'repeat': 0,
                               'load_selection': 'fixed explicit verification load' if config.get('fault_input_tps') else 'common accepted rate below all selected healthy frontiers'})
    trials=[dict(trial,repeat=repeat) for trial in trials for repeat in range(config['repeats'])]
    if config.get('silent_window'):
        trials = [dict(trial, silent_window=True) for trial in trials]
    trials = [_identify_trial(trial, ordinal) for ordinal, trial in enumerate(trials)]
    result = {'schema': 1, 'kind': KIND, 'status': 'planned', 'config': config,
              'specification': {'manifest_sha256': hashlib.sha256(raw).hexdigest(),
                                'review_status': manifest.get('review_status'),
                                'files': [{'path': name, 'sha256': sha, 'bytes': len(data)} for name, data, sha in verified]},
              'upstreams': {p: list(UPSTREAMS[p]) if UPSTREAMS[p] else None for p in config['protocols']},
              'trials': trials, 'trial_count': len(trials),
              'supplemental_limit': len(config['protocols']) * len(config['committees']) * config['supplemental_points_or_reruns_per_curve'],
              'requested_values_are_not_effective_adapter_values': True,
              'comparison_eligible': False}
    if 'refinement' in config:
        from load_refinement import trial_limit
        result['supplemental_limit'] = trial_limit(config) * len(config['committees'])
        result['maximum_trial_count'] = len(trials) + result['supplemental_limit']
    result['plan_sha256'] = digest(result)
    return result


def validate_plan(plan, *, root=spec_provenance.ROOT):
    expected = create_plan(plan['config'], root=root)
    if json.loads(json.dumps(expected)) != plan:
        raise ValueError('campaign plan or selected specification changed')
    return plan

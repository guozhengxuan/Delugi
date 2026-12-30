"""Restartable compact campaign: owned fleet -> publication -> runs -> cleanup.

Paid operations occur only in Backend.acquire, after every configuration,
artifact and lease has been checked. A recorded in-flight run is never silently
rerun. Failed and zero-output runs stay in the common table.
"""
from __future__ import annotations
from datetime import datetime, timezone
from pathlib import Path
import copy
import csv
import hashlib
import itertools
import math
import tempfile
import json
import re
import subprocess
import tarfile
import time
import uuid

import alibaba_deployment as cloud
import aliyun_bench
import campaign_adapters as adapters
import compact_campaign as contract
import deployment_prepare as prep
import experiment_retention
import remote_native
import load_refinement
import refinement_budget
import trial_storage

KIND='delugi-compact-execution-v1'
NATIVE={'mysticeti-c':'mysticeti','autobahn':'autobahn','simpleit-mempool':'simpleit-mempool','simpleit-dispersed':'simpleit-dispersed'}
NATIVE_ROLES = {**NATIVE, 'autobahn-blips':'autobahn-blips', 'commit-moonshot':'commit-moonshot'}


def catalog_keys(protocols):
    return {'common' if p in ('raptr','delugi') else p for p in protocols}


def check_lease_window(plan, nodes, leases, remaining, *, observed_wan=False, bandwidth_probe_s=0):
    """Reject impossible plans. Startup, collection and verification require additional margin."""
    config = plan['config']
    count = sum(t['nodes']==nodes for t in plan['trials'])
    if 'refinement' in config:
        count += load_refinement.trial_limit(config)
    seconds = sum(config['duration'][k] for k in ('measure_s','drain_s')) + config['duration'].get('warmup_s',0)
    required = max(count*seconds, (count-1)*seconds + remaining) + bandwidth_probe_s
    if any(lease['lifetime_hours']*3600 < required for lease in leases):
        raise ValueError(f'lease too short for {count} possible n={nodes} trials and remaining-time guard '
                         f'({required} seconds before setup and collection)')
    if observed_wan and any(lease['internet_max_bandwidth_out'] != config['network']['validator_egress_mbps']
                            for lease in leases):
        raise ValueError('observed WAN egress must match the saved provider bandwidth exactly')


def error_summary(error):
    # Provider exceptions can contain signed request URLs or credential fields.
    # Retain their class/code, never serialize the whole SDK exception to CSV/UI.
    if isinstance(error,(ValueError,RuntimeError,TimeoutError)):
        return f'{type(error).__name__}: {str(error)[:2000]}'
    code=getattr(error,'code',None)
    suffix=f' ({code})' if isinstance(code,str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',code) else ''
    return type(error).__name__+suffix+'; operation failed, retained state requires inspection'


def read(path):
    path=Path(path).expanduser().resolve()
    if not path.is_file() or path.stat().st_size>16*1024**2:raise ValueError('bounded configuration file required')
    return json.loads(path.read_text())


# Preserve the public single-file bound for legacy readers and tests.
MAX_TRIAL_RESULT_BYTES = trial_storage.FILE_BYTES
_result_size = trial_storage.regular_size
_read_result_object = trial_storage.read


class TCPBindingError(ValueError):
    """The result is intact but the accompanying TCP observation changed."""


def read_trial_result(path, expected_sha256):
    """Use the same immutable pair on dispatch, resume and standalone plotting."""
    result = _read_result_object(path, expected_sha256)
    if 'tcp_window_sha256' in result:
        if 'tcp_window' in result:
            raise ValueError('ambiguous TCP evidence')
        try:
            result['tcp_window'] = _read_result_object(
                Path(path).with_name('tcp-window.json'), result.pop('tcp_window_sha256'))
        except (ValueError, OSError) as error:
            raise TCPBindingError('TCP window evidence missing or changed') from error
    return result


_save_trial_result = trial_storage.write_result


def _store_or_fail(path, result, protocol, nodes):
    """A capacity failure after confirmed isolation costs one measurement only.

    Never downgrade a changed binding, unsafe path, missing receipt, unknown
    process, failed TCP restoration or I/O error. The normal replay and
    environment checks still run on the saved failure before the next trial.
    """
    import failure_logs
    try:
        _save_trial_result(path, result)
        return result
    except trial_storage.CapacityError:
        if not failure_logs.confirmed(result, protocol, nodes):
            raise
        if result.get('failure_kind') == 'raptr_round_shortfall':
            raise  # requires its complete certified output on replay
        keep = ('trial_cleanup', 'trial_isolation', 'nonce', 'protocol', 'network',
                'network_shaping', 'network_shaping_cleanup', 'cleanup', 'deployment_cleanup',
                'process_failures', 'supervisor_failures', 'failure_logs', 'completion',
                'cpu_resources', 'cpu_missing_replicas', 'tcp_window')
        failed = {k:result[k] for k in keep if k in result}
        failed.update(status='failed', failure_kind='controller_postprocess',
                      error='Trial evidence exceeded the controller storage budget')
        if not failure_logs.confirmed(failed, protocol, nodes):
            raise
        _save_trial_result(path, failed)
        return failed


def file_binding(path):
    path=Path(path).expanduser().resolve()
    return {'path':str(path),'sha256':prep.sha(path)}


def native_settings(resolved):
    e=resolved['effective'];p=resolved['protocol'];case=resolved['case'];n=resolved['nodes']
    result={'rate':e['total_honest_input_tps'],'useful_bytes':e['useful_transaction_bytes'],
        'warmup':0,'duration':e['duration']['measure_s'],'drain':e['duration']['drain_s'],'bound_ms':e['timing']['Delta_ms'],
        'population_profile':adapters.NATIVE,'faulty':e['faulty_identities'],
        'network':{'delay_ms':e['network']['added_one_way_delay_ms'],'rate_mbps':e['network']['validator_egress_mbps']}}
    # Native finite plans run continuously. Slice only after local verification.
    if e['duration'].get('warmup_s'):
        if p == 'autobahn':
            result['warmup'] = e['duration']['warmup_s']
        else:
            result['discard_prefix_s'] = e['duration']['warmup_s']
            result['duration'] += result['discard_prefix_s']
    if e.get('preconnect') and p == 'autobahn':
        result['preconnect'] = True
    if p.startswith('simpleit'):
        result.update(case=case,batch_bytes=e['batching']['useful_bytes_target'],
                      round_timeout_multiplier=e['timing']['round_timeout_multiplier'])
        if p=='simpleit-mempool':
            from baselines import simpleit_remote
            result.update(simpleit_remote.mempool_controls(e))
    elif p in ('autobahn','autobahn-blips'):result.update(batch_bytes=e['batching']['native_batch_bytes'],batch_ms=e['batching']['max_wait_ms'],
                                    threshold_signatures=e.get('threshold_signatures',False),
                                    use_fast_path=e['use_fast_path'],
                                    view_timeout_ms=e['timing']['timeout_ms'],
                                    fast_path_timeout_ms=e['timing']['fast_path_ms'])
    else:result.update(batch_ms=e['batching']['ingress_wakeup_ms'],leader_timeout_ms=e['timing']['leader_timeout_ms'])
    if case=='silent-first-leader':result['case']=case
    elif case=='missing-data' and not p.startswith('simpleit'):
        result.update(omit_replica=0,omission_after=0,omission_seconds=e['duration']['measure_s'],publish_to_replica=list(range(2,n)))
    if 'startup_seconds' in e:result['startup_seconds']=e['startup_seconds']
    if 'publication_test' in e:
        if p != 'mysticeti-c' or case != 'healthy':
            raise ValueError('unexpected native publication treatment')
        result['publication_test'] = copy.deepcopy(e['publication_test'])
    remote_native.native.settings({k:v for k,v in result.items() if k!='network'},n,NATIVE_ROLES[p])
    return result


def validate_resolved(arms):
    """Preflight every concrete rate before a lease can be acquired."""
    for arm in arms:
        if arm['protocol'] in (*NATIVE, 'autobahn-blips'):
            native_settings(arm)


def validate_artifacts(config,catalog):
    needed=catalog_keys(config['protocols'])
    if set(catalog)!=needed:raise ValueError('artifact catalog must cover exactly the selected implementations')
    bindings={}
    release_receipts=set()
    for p,item in catalog.items():
        if p=='common':
            if set(item)!= {'publication','local_verifier'}:raise ValueError('common publication and local Delugi verifier required')
            publication=read(item['publication']);archive=Path(publication['archive'])
            if prep.sha(archive)!=publication['sha256']:raise ValueError('common artifact archive changed')
            # Bounded source/role check before cloud APIs. Full binary, receipt,
            # loader and archived dependency verification also runs on each host.
            with tarfile.open(archive,'r:gz') as incoming:
                m=incoming.getmember('manifest.json')
                if not m.isfile() or m.size>4*1024**2:raise ValueError('invalid common publication manifest')
                manifest=json.load(incoming.extractfile(m))
                if manifest.get('profile')!='release' or manifest.get('protocols')!=['delugi','raptr'] or manifest.get('machine')!='x86_64':
                    raise ValueError('Alibaba g9i requires the common x86_64 Linux release artifact')
                if manifest['binary_sha256']!=publication['binary_sha256']:raise ValueError('publication node hash differs')
                member=incoming.getmember('build-receipt.json')
                if not member.isfile() or member.size>16*1024**2:
                    raise ValueError('invalid common build receipt')
                receipt=incoming.extractfile(member).read()
                native_stamp=json.loads(receipt)
                release_receipts.add(hashlib.sha256(receipt).hexdigest())
                if 'rocksdb-records' not in native_stamp.get('compiled_features',{}).get('delugi-core',[]):
                    raise ValueError('common Linux publication must include Delugi shared RocksDB records')
                for name in remote_native.RUNTIME_FILES:
                    if not name.endswith('.py'):continue
                    if manifest['files'].get('source/'+name,{}).get('sha256')!=prep.sha(prep.ROOT/name):
                        raise ValueError('common publication predates the selected campaign runtime: '+name)
            from run_network import verify_shared_delugi_build
            verifier=item['local_verifier']
            if set(verifier)!= {'binary','build_receipt'}:raise ValueError('explicit local verifier binary/receipt required')
            stamp,_=verify_shared_delugi_build(Path(verifier['binary']),Path(verifier['build_receipt']),'shared-rocksdb-written-v1')
            for name,sha in stamp['sources'].items():
                if manifest['files'].get('source/'+name,{}).get('sha256')!=sha:raise ValueError('local verifier and Linux core sources differ')
            bindings[p]={'publication':file_binding(item['publication']),'archive':file_binding(archive),
                'local_verifier':{key:file_binding(value) for key,value in verifier.items()}}
        elif 'unified_archive' in item:
            import unified_publication
            lanes = (p == 'commit-moonshot' and
                     config.get('protocol_options',{}).get(p,{}).get('dissemination')=='simpleit')
            fields = ('unified_archive','sha256') + (('lane_dealer',) if lanes else ())
            contract.fields(item, fields, 'unified native archive')
            verified = unified_publication.validate(item['unified_archive'], p)
            if verified['sha256'] != item['sha256']:
                raise ValueError('unified publication hash changed')
            release_receipts.add(verified['pin']['receipt_sha256'])
            bindings[p] = {'archive':file_binding(item['unified_archive'])}
            if lanes:
                import moonshot_remote
                moonshot_remote.checked_lane_dealer(item['lane_dealer'])
                bindings[p]['lane_dealer'] = {key:file_binding(value) for key,value in item['lane_dealer'].items()}
        else:
            if contract.publication_schedule(config) or config.get('silent_window'):
                raise ValueError('WAN robustness requires a unified Linux publication')
            if config.get('host_vcpus') == 8:
                raise ValueError('8-vCPU campaigns require one unified Linux build receipt')
            if p == 'mysticeti-c' and (config.get('duration', {}).get('warmup_s')
                    or max(config.get('total_honest_input_tps') or [0]) > 80_000):
                raise ValueError('warmed or high-rate Mysticeti-C requires a unified Linux publication')
            if config.get('protocol_options',{}).get(p,{}).get('threshold_signatures'):
                raise ValueError('threshold signatures require a unified Linux publication')
            if p not in NATIVE:
                raise ValueError(p+' requires a unified Linux archive')
            if set(item)!= {'archive'}:raise ValueError('native artifact requires one built archive')
            manifest,_=prep.archived_manifest(item['archive'])
            if manifest.get('kind')!='delugi-built-artifacts' or manifest['receipt']['protocol']!=NATIVE[p]:
                raise ValueError('native publication role differs')
            pin=remote_native.pin_for(NATIVE[p])
            with tarfile.open(item['archive']) as incoming:
                for binary in manifest['receipt']['binaries']:
                    name='artifacts/'+binary['name']
                    with incoming.extractfile(name) as stream:header=stream.read(20)
                    if header[:6]!=b'\x7fELF\x02\x01' or header[18:20]!=b'\x3e\x00':
                        raise ValueError('native publication must be Linux x86_64')
                    stamp=json.load(incoming.extractfile(name+'.build.json'))
                    provenance=stamp.get('provenance',{})
                    if any(provenance.get(k)!=pin[k] for k in ('commit','patch_sha256')):
                        raise ValueError('native publication source pin/patch differs from this campaign')
            # Native runtime is installed independently for each run; source pins
            # and patch hashes are additionally checked by remote_native preflight.
            bindings[p]={'archive':file_binding(item['archive'])}
    if len(release_receipts)>1:
        raise ValueError('selected archives come from different unified builds')
    return bindings


def validate_authorization(plan,authorization):
    if plan['config'].get('host_vcpus') == 8:
        raise ValueError('eight-vCPU workloads require the resource-bound Fabric controller')
    contract.fields(authorization,('schema','kind','plan_sha256','catalog','fleets'),'execution authorization')
    if authorization['schema']!=1 or authorization['kind']!=KIND or authorization['plan_sha256']!=plan['plan_sha256']:
        raise ValueError('execution authorization must bind this exact campaign plan')
    if set(authorization['fleets'])!={str(n) for n in plan['config']['committees']}:raise ValueError('one owned fleet lease per selected committee required')
    catalog=read(authorization['catalog'])
    bindings=validate_artifacts(plan['config'],{p:catalog[p] for p in catalog_keys(plan['config']['protocols']) if p in catalog})
    leases={}
    for key,fleet in authorization['fleets'].items():
        contract.fields(fleet,('lease_plan','lease_state','ssh'),'fleet')
        selected=cloud.validate_plan(read(fleet['lease_plan']))
        check_lease_window(plan,int(key),[selected],1800)
        if selected.get('profile')!=adapters.NATIVE or selected['maximum_instances']!=int(key):
            raise ValueError('lease must bind the exact compact committee')
        if selected['region']!='ap-southeast-1':raise ValueError('first compact deployment is Singapore')
        ssh=fleet['ssh']
        contract.fields(ssh,('user','identity_file','known_hosts_file','python_executable','network_interface','host_key_policy'),'SSH placement')
        if ssh['host_key_policy'] not in ('pretrusted','first-use-owned-address'):
            raise ValueError('declare pretrusted host keys or first-use trust at exact provider-owned addresses')
        if ssh['user']!='root' or not Path(ssh['identity_file']).expanduser().is_file():raise ValueError('reviewed root SSH identity required')
        if not Path(ssh['python_executable']).is_absolute() or not ssh['network_interface']:raise ValueError('explicit interpreter/interface required')
        lease_path=Path(fleet['lease_state']).expanduser().resolve()
        if lease_path.exists():
            state=read(lease_path)
            if state['plan']!=selected:raise ValueError('existing lease state belongs to another plan')
        # Read and validate the aggregate ledger before an SDK is instantiated.
        from campaign_budget import Ledger
        ledger=Ledger(selected['campaign_budget']['path'])
        with ledger.locked():
            state=ledger._load()
            if state['authorization_sha256']!=selected['campaign_budget']['authorization_sha256']:raise ValueError('campaign spending evidence differs')
        leases[key]=file_binding(fleet['lease_plan'])
    validate_resolved(adapters.resolve_plan(plan))
    return {'catalog':file_binding(authorization['catalog']),'artifacts':bindings,'leases':leases,
        'runtime':{p:prep.sha(prep.ROOT/p) for p in remote_native.RUNTIME_FILES}}


def metrics(result, protocol=None):
    import campaign_traffic
    reduced=result.get('reduction',result)
    cohort=reduced.get('cohort')
    if cohort is None:return None
    w=cohort['window'];scheduled=cohort['scheduled'];admitted=cohort['admitted'];completed=cohort['completed']
    lat=cohort['admission_to_output']
    return {'scheduled':scheduled,'admitted':admitted,'completed':completed,'unfinished':cohort['unfinished'],
        'admission_fraction':admitted/scheduled if scheduled else 0,'completion_fraction':completed/scheduled if scheduled else 0,
        'goodput_tps':w['unique_completion_tps'],'pending_at_end':w['pending_at_end'],
        'p50_ms':lat['p50']['value_ms'],'p95_ms':lat['p95']['value_ms'],'p99_ms':lat['p99']['value_ms'],
        'p95_status':lat['p95']['status'],'stability':w.get('stability'),
        **campaign_traffic.normalize(protocol,result)}


def accepted(row):
    m=row.get('metrics')
    if row['status'] not in ('completed','passed') or not m:
        return False
    for key in ('admission_fraction', 'completion_fraction'):
        fraction = m.get(key)
        if type(fraction) not in (int, float) or not .99 <= fraction <= 1:
            return False
    # Exclude warmup carry-in and drain-only output. Older cohort exports
    # report measurement goodput without an explicit window count.
    output = m.get('measurement_completion_count')
    if output is None:
        output = m.get('goodput_tps')
    if type(output) not in (int, float) or not math.isfinite(output) or output <= 0:
        return False
    samples=(m.get('stability') or {}).get('samples',[])
    if (len(samples) != 11 or any(type(x.get('pending_admitted')) is not int
                                 or x['pending_admitted'] < 0 for x in samples)):
        return False
    # At most 1% of the second-half offered population accumulating during the
    # second half. Fixed startup backlog is not interpreted as sustained growth.
    return samples[-1]['pending_admitted']-samples[5]['pending_admitted']<=row['rate']*row.get('duration_s',60)/2*.01


def fault_rate(rows,config,nodes):
    common=[]
    for rate in config['total_honest_input_tps']:
        selected=[r for r in rows if r['nodes']==nodes and r['case']=='healthy' and r['rate']==rate]
        if {r['protocol'] for r in selected}==set(config['protocols']) and all(accepted(r) for r in selected):common.append(rate)
    if not common:return None
    # Choose one common accepted point below the largest accepted point when
    # possible. No per-protocol load tuning is hidden in fault comparisons.
    return common[-2] if len(common)>1 else common[0]


def table(rows, path):
    """Expose either the last complete CSV or this entire replacement."""
    from sweep_results import profile_id, profile_label
    path = Path(path)
    fields=['trial_id','protocol','nodes','case','rate','status','scheduled','admitted','completed','unfinished',
        'admission_fraction','completion_fraction','goodput_tps','pending_at_end','p50_ms','p95_ms','p99_ms','p95_status',
        'traffic_measurement_written_bytes','traffic_sampled_total_written_bytes','traffic_window_quality','traffic_boundary','error']
    if any('trial_vcpus' in row for row in rows):
        fields.extend(['trial_vcpus', 'supervised_cpu_seconds', 'cpu_min_samples', 'largest_child_peak_rss_bytes'])
    if any('tcp_window' in row for row in rows):
        fields.extend(['requested_tcp_retain_after_idle', 'requested_tcp_sample_ms'])
    fields.extend(['profile_id', 'profile_label'])
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        pending = Path(tmp) / 'results.csv'
        with pending.open('w', newline='') as out:
            writer = csv.DictWriter(out, fieldnames=fields, extrasaction='ignore')
            writer.writeheader()
            for row in rows:
                requested = {'requested_tcp_'+k:v for k,v in row.get('tcp_window',{}).items()}
                writer.writerow({**row, **(row.get('metrics') or {}), **requested,
                                 'profile_id':profile_id(row), 'profile_label':profile_label(row)})
        pending.replace(path)


def retain_unrun(state, plan):
    """Keep every selected cell visible when a bounded campaign stops early."""
    done={row['trial_id'] for row in state['rows']}
    for trial in load_refinement.trials(plan, state):
        if trial['id'] not in done:
            state['rows'].append({**trial_row(trial, plan),
                'status':'not_run','error':'campaign stopped before dispatch'})


def trial_row(trial, plan):
    config = plan['config']
    row = {'trial_id':trial['id'], 'nodes':trial['nodes'], 'case':trial['case'],
           'protocol':trial['protocol'], 'rate':trial['total_honest_input_tps'],
           'repeat':trial['repeat'], 'duration_s':config['duration']['measure_s'],
           'phase':trial.get('phase', 'coarse' if trial['case']=='healthy' else 'fault')}
    if 'trial_vcpus' in trial:
        row['trial_vcpus'] = trial['trial_vcpus']
    if 'publication_test' in trial:
        test = trial['publication_test']
        # Keep every producer in the native workload. Label controls separately
        # in the exported CSV and plots so they cannot pool with impaired arms.
        row['publication_test'] = copy.deepcopy(test)
        row['case'] = 'publication-' + test['kind'] + ('-control' if test['control'] else '')
        row['phase'] = 'control' if test['control'] else 'fault'
    if trial.get('silent_window'):
        row['silent_window'] = True
    if config.get('host_vcpus') == 8:
        row['profile_sha256'] = contract.digest(config)
        row['host_vcpus'] = 8
        opts = config['protocol_options'][trial['protocol']]
        if trial['protocol'] == 'raptr':
            row['qs_poll_ms'] = opts.get('quorum_store', {}).get('batch_generation_poll_interval_ms', 150)
        if trial['protocol'] == 'commit-moonshot':
            row['dissemination'] = opts.get('dissemination', 'local')
        row['heavy_trace'] = bool(opts.get('causal_trace') or opts.get('latency_trace'))
    if config['duration'].get('warmup_s'):
        row['warmup_s'] = config['duration']['warmup_s']
    if 'schedule' in config or config.get('host_vcpus') == 8:
        policy = trial.get('tcp_window', config.get('tcp_window'))
        if policy is not None:
            row['tcp_window'] = dict(policy)
    import sweep_results
    row.update(sweep_results.profile_fields(row, config.get('protocol_options', {}).get(trial['protocol'], {})))
    return row


def dispatch_order(plan, state, n, state_path):
    """Only extend the grid once the preceding coarse results are durable."""
    done = {r['trial_id'] for r in state['rows']}
    base = [t for t in plan['trials'] if t['nodes']==n and t['id'] not in done]
    yield from (t for t in base if t['case']=='healthy')
    if 'refinement' in plan['config']:
        decisions = state['refinements']
        while True:
            decision = load_refinement.decide(plan, state['rows'], n)
            if decision != decisions.get(str(n)):
                decisions[str(n)] = decision
                aliyun_bench.save(state_path, state)
            pending = [t for t in load_refinement.supplemental(plan, decision) if t['id'] not in done]
            if not pending:
                break
            yield from pending
            if not load_refinement.per_protocol(plan['config']):
                break
            done.update(t['id'] for t in pending)
    yield from (t for t in base if t['case']!='healthy')


def bandwidth_evidence(plan, state, output):
    """Check the frozen fleet probe even on a completed campaign or offline replay."""
    required = state['identity'].get('bandwidth_requirements', {})
    evidence, passed = [], set()
    for i, claim in enumerate(state.get('bandwidth_checks', [])):
        n = claim['nodes']
        path = output/'network'/f'bandwidth-{n}-{i}.json'
        if not path.is_file() or path.is_symlink() or prep.sha(path) != claim['sha256']:
            raise ValueError('bandwidth qualification missing or changed')
        test = read(path)
        if (test['nodes'] != n or test['plan_sha256'] != plan['plan_sha256']
                or test['target_mbps'] != plan['config']['network']['validator_egress_mbps']
                or test['options'] != required.get(str(n)) or test['passed'] is not claim['passed']
                or (test['passed'] and (test['errors'] or len(test['hosts']) != n))):
            raise ValueError('bandwidth qualification inconsistent with campaign')
        if test['passed'] is True:
            import wan_bandwidth
            wan_bandwidth.verify_pass(test)
            if test['options'].get('diagnostic_only'):
                if (state.get('source') != 'delugi-gcp-run-v1'
                        or claim.get('diagnostic_only') is not True
                        or claim.get('inventory_sha256') != test['inventory_sha256']
                        or set(test.get('gcp_egress', {})) != {str(i) for i in range(n)}
                        or len(test.get('timing', [])) != test['required_streams']):
                    raise ValueError('missing or inconsistent GCP diagnostic evidence')
            passed.add(str(n))
        evidence.append({k:test[k] for k in
            ('nodes','passed','target_mbps','options','hosts','errors','inventory_sha256')})
    for n in required:
        ran = any(str(row['nodes']) == n and row.get('result') for row in state['rows'])
        if n not in passed and (ran or state['status'].startswith('completed')):
            raise ValueError('missing passed bandwidth qualification')
    return evidence


def _verified_raptr_shortfall(result, nodes):
    """Accept only an authenticated, finite run that failed the round-four gate."""
    import failure_logs
    import replica_evidence
    nonce = result.get('nonce')
    drain = result.get('adaptive_drain')
    progress = result.get('raptr_progress')
    reports = result.get('replica_evidence')
    if (not isinstance(nonce, str) or not re.fullmatch('[0-9a-f]{32}', nonce)
            or not isinstance(drain, dict) or drain.get('errors') != {}
            or not isinstance(progress, dict) or not isinstance(reports, list) or len(reports) != nodes
            or result.get('correct_replicas') != list(range(nodes))
            or any(k in result for k in ('process_failures', 'supervisor_failures', 'reduction', 'cohort'))):
        return False
    rounds = progress.get('highest_round')
    ids = {str(i) for i in range(nodes)}
    if (not isinstance(rounds, dict) or set(rounds) != ids
            or any(type(r) is not int or r < 0 for r in rounds.values())):
        return False
    stalled = [i for i in range(nodes) if rounds[str(i)] < 4]
    if not stalled or progress.get('below_round_four') != stalled:
        return False
    # Replica indices are integers in memory and strings in the saved result.
    evidence = []
    for key in ('authentication', 'completion', 'cleanup'):
        entries = result.get(key)
        if (not isinstance(entries, dict) or len(entries) != nodes or set(map(str, entries)) != ids
                or not all(isinstance(v, dict) for v in entries.values())):
            return False
        evidence.append({str(i): v for i, v in entries.items()})
    auth, completion, cleanup = evidence
    proof = {'status': 'failed'}
    failure_logs.confirm_cleanup(proof, result['cleanup'], result.get('network'))
    if 'trial_cleanup' not in proof:
        return False
    for i, report in enumerate(reports):
        certificate, stop = auth[str(i)], cleanup[str(i)]
        receipt = certificate.get('receipt_sha256')
        if (certificate.get('verified') is not True or type(certificate.get('signer')) is not int
                or certificate['signer'] != i or not isinstance(receipt, str) or not re.fullmatch('[0-9a-f]{64}', receipt)
                or not isinstance(report, dict) or report.get('binding') != receipt
                or report.get('protocol') != 'raptr' or report.get('run') != nonce * 2
                or type(report.get('origin')) is not int or report['origin'] != i
                or not isinstance(report.get('prefix'), list) or certificate.get('sections') != len(report['prefix'])
                or report.get('sha256') != replica_evidence.fingerprint({k:v for k,v in report.items() if k != 'sha256'})
                or completion[str(i)] != stop or not failure_logs.stopped(stop, nonce)
                or stop['exit_code'] != 0 or stop.get('status') != 'completed' or stop.get('aborted') is not False
                or stop.get('cleanup_confirmed') is not True or stop.get('error')):
            return False
        warmup = report.get('warmup', {})
        for field, signed in (('scheduled','planned'), ('admitted','admitted'), ('completed','origin_completed')):
            if (not isinstance(warmup, dict) or type(report.get(field)) is not int
                    or type(warmup.get(field, 0)) is not int or type(certificate.get(signed)) is not int
                    or replica_evidence.full_count(report, field) != certificate[signed]):
                return False
    return True


def isolated_replica_failure(result, nodes, *, protocol=None, case=None):
    """Accept only a reclaimed trial. Legacy exits retain their narrower rules."""
    import failure_logs
    if result.get('status') != 'failed' or any(result.get(k) for k in (
            *failure_logs.CLEANUP_ERRORS, 'startup_failure', 'supervisor_errors')):
        return False
    proof = result.get('trial_cleanup')
    if (not isinstance(proof, dict) or proof.get('processes_stopped') is not True
            or proof.get('network_restored') is not True or proof.get('hosts') != list(range(nodes))
            or any(type(i) is not int for i in proof['hosts'])):
        return False
    marked = 'trial_isolation' in result
    if marked and not failure_logs.confirmed(result, protocol, nodes):
        return False
    if result.get('verification_failures') and not marked:
        return False
    if result.get('failure_kind') == 'raptr_round_shortfall':
        return (not result.get('verification_failures') and protocol == 'raptr' and case == 'healthy'
                and _verified_raptr_shortfall(result, nodes))
    exits = result.get('process_failures', {})
    if not isinstance(exits, dict) or (not marked and not exits):
        return False
    ids = {str(i) for i in range(nodes)}
    supervisors = result.get('supervisor_failures', {})
    if not marked and (not isinstance(supervisors, dict)
                       or not set(map(str, supervisors)) <= set(map(str, exits))):
        return False
    return all(str(i) in ids and type(code) is int and code != 0 for i, code in exits.items())


def check_progress(plan, state, output):
    """Authenticate persisted inputs before a resume can schedule additional trials."""
    import sweep_results
    bandwidth_evidence(plan, state, output)
    expected = {t['id']: trial_row(t, plan) for t in load_refinement.trials(plan, state)}
    if 'schedule' in plan['config'] and [r['trial_id'] for r in state['rows']] != list(expected)[:len(state['rows'])]:
        raise ValueError('persisted trials differ from schedule order')
    for row in state['rows']:
        target = expected.pop(row['trial_id'], None)
        if (target is None or row.get('tcp_window') != target.get('tcp_window')
                or row.get('trial_vcpus') != target.get('trial_vcpus')
                or any(row.get(k)!=v for k,v in target.items() if v is not None)):
            raise ValueError('unexpected or duplicate persisted trial')
        if (row.get('host_vcpus') == 8 and row.get('status') in sweep_results.SUCCESS
                and row.get('build_binding_sha256') != sweep_results.build_digest(state, row['protocol'])):
            raise ValueError('saved build digest differs from campaign')
        if row.get('result'):
            path = output/'trials'/row['trial_id']/'result.json'
            saved = read_trial_result(path, row['result']['sha256'])
            if saved.get('status') == 'failed' and not isolated_replica_failure(
                    saved, row['nodes'], protocol=row['protocol'], case=row['case']):
                raise ValueError('missing confirmed isolation of replica failure')
            if saved.get('status') in (*sweep_results.SUCCESS, 'failed'):
                check_trial_environment(plan, state, saved, row)
                if 'schedule' in plan['config']:
                    controls = output/'resolved'/(row['trial_id'] + '.json')
                    if (controls.is_symlink() or not controls.is_file()
                            or read(controls)['effective'].get('tcp_window') != target.get('tcp_window')):
                        raise ValueError('resolved TCP setting differs from plan')
                    if 'trial_vcpus' in row:
                        check_cpu_controls(plan, row, read(controls))
                if saved.get('status') in sweep_results.SUCCESS:
                    if 'publication_test' in target or target.get('silent_window'):
                        from robustness import wan
                        controls = output/'resolved'/(row['trial_id'] + '.json')
                        if controls.is_symlink() or not controls.is_file():
                            raise ValueError('missing or linked robustness arm')
                        arm = read(controls)
                        trial = next(t for t in plan['trials'] if t['id'] == row['trial_id'])
                        expected_arm = adapters.resolve(contract.trial_config(plan['config'], trial),
                            trial['protocol'], trial['nodes'], row['rate'], trial['case'])
                        if contract.digest(arm) != contract.digest(expected_arm):
                            raise ValueError('stored robustness arm differs from plan')
                        wan.check_evidence(arm, saved, path.parent)
                    sweep_results.check_controls(saved,row,plan['config']['protocol_options'][row['protocol']])
            if row['status'] != saved['status'] or sweep_results.metrics(saved, row) != row.get('metrics'):
                raise ValueError('saved trial metrics changed')
        elif row['status'] in ('passed','completed','failed'):
            raise ValueError('missing saved trial result')
    if expected and state['status'].startswith('completed'):
        raise ValueError('completed sweep is missing trials')
    if state['status'].startswith('completed') and (
            any(r['status'] == 'failed' for r in state['rows']) != (state['status'] == 'completed_with_failures')):
        raise ValueError('completed sweep failure count differs from saved rows')


def check_cpu_controls(plan, row, resolved):
    if 'trial_vcpus' not in row:
        return
    trial = next(t for t in plan['trials'] if t['id'] == row['trial_id'])
    expected = adapters.resolve(contract.trial_config(plan['config'], trial),
                                row['protocol'], row['nodes'], row['rate'], row['case'])
    if contract.digest(resolved) != contract.digest(expected):
        raise ValueError('resolved CPU settings differ from plan')


def check_trial_environment(plan, state, result, row):
    import cpu_pilot
    if result.get('status') in ('passed','completed') or 'trial_isolation' in result:
        cpu_pilot.check(plan, row, result)
    import tcp_window
    local = state.get('source') in ('uniform-loopback-v1', 'unshaped-loopback-v1')
    policy = plan['config'].get('tcp_window')
    if 'schedule' in plan['config'] and row.get('phase') != 'refined':
        trial = next(t for t in plan['trials'] if t['id'] == row['trial_id'])
        policy = contract.trial_config(plan['config'], trial).get('tcp_window')
    tcp_window.check(result.get('tcp_window'), policy, row['nodes'], local)


def _analyze_trial(plan, state, result, row, effective, directory):
    """Only ordinary evidence errors *after* isolation may fail one cell."""
    import failure_logs
    import sqlite3
    import sweep_results
    from stage_summary import trial_summary

    if result['status'] not in sweep_results.SUCCESS:
        return result, None
    if ('publication_test' in row and not all(result.get(k) for k in ('publication_evidence', 'publication_metrics'))
            or row.get('silent_window') and not result.get('silent_evidence')):
        raise ValueError('missing verified WAN robustness evidence')
    # Misapplied treatments, identity drift or failed TCP restoration must
    # stop the sweep even if the adapter successfully reaped its processes.
    check_trial_environment(plan, state, result, row)
    sweep_results.check_controls(result, row, effective)
    protocol = row['protocol']
    if ('origin_stages' in result and 'nonce' in result
            and result.get('stage_run_id') != result['nonce'] * (2 if protocol == 'raptr' else 1)):
        raise ValueError('stage report and remote trial nonce differ')
    try:
        trial_summary(result, protocol, row['nodes'], effective)
        enriched = sweep_results.with_output_gaps(result, directory)
        return enriched, sweep_results.metrics(enriched, row)
    except (ValueError, KeyError, TypeError, ArithmeticError, sqlite3.DatabaseError) as error:
        if (not failure_logs.confirmed(result, protocol, row['nodes'])
                or result['trial_isolation']['phase'] != 'postprocess'):
            raise
        return dict(result, status='failed', failure_kind='controller_postprocess',
                    error='trial evidence processing failed (' + type(error).__name__ + ')'), None


def run_published(resolved, published, output, catalog, mode='controlled', *, log_sample_hosts=None, persist_result=True, defer_verification=False):
    import cpu_pilot
    requested = resolved.get('requested', {})
    robustness = (contract.publication_schedule(requested) or 'silent_window' in requested or
                  bool({'silent_window','publication_test','publication_trial_id'} & set(resolved['effective'])))
    if robustness:
        from robustness import wan
        if defer_verification:
            raise ValueError('WAN robustness requires live collection of native evidence')
        wan.check_arm(resolved)
    published = cpu_pilot.placement(resolved, published)
    def run():
        return _run_published(resolved, published, output, catalog, mode, log_sample_hosts=log_sample_hosts, defer_verification=defer_verification)

    if resolved.get('requested', {}).get('tcp_window') != resolved['effective'].get('tcp_window'):
        raise ValueError('resolved TCP setting differs from plan')
    if 'tcp_window' in resolved['effective']:
        import tcp_window
        hosts = published.get('inventory', published)['hosts']
        if len(hosts) != resolved['nodes']:
            raise ValueError('TCP window policy requires the entire committee')
        result, report = tcp_window.observe(resolved['effective']['tcp_window'], hosts, run)
        result['tcp_window'] = report
    else:
        result = run()
    if robustness and result.get('status') in ('completed', 'passed'):
        wan.check_evidence(resolved, result, Path(output), recording=True)
    if persist_result:
        return _store_or_fail(Path(output) / 'result.json', result, resolved['protocol'], resolved['nodes'])
    return result  # The campaign owns persistence after analysis and TCP collection.


def _run_published(resolved, published, output, catalog, mode, *, log_sample_hosts, defer_verification=False):
    p = resolved['protocol']
    options = {'defer_verification':True} if defer_verification else {}
    logs = {} if log_sample_hosts is None else {'log_sample_hosts': log_sample_hosts}
    if p in ('delugi', 'raptr'):
        import common_sustained_remote as common
        if p=='delugi':
            return common.run_delugi(resolved,published,catalog['common']['local_verifier'],output,network_mode=mode,persist_result=False,**options)
        return common.run_raptr(resolved,published,output,network_mode=mode,persist_result=False,**logs,**options)
    if p=='commit-moonshot':
        import moonshot_remote
        if resolved['effective'].get('dissemination')=='simpleit':
            published=dict(published,lane_dealer=catalog[p]['lane_dealer'])
        return moonshot_remote.run(resolved,published,output,network_mode=mode,persist_result=False,**options)
    values = native_settings(resolved)
    if mode!='controlled':
        values['network']['mode']=mode
    return remote_native.execute(remote_native.plan(published,values),output,persist_result=False,**logs,**options)


class Backend:
    def __init__(self,authorization,root):
        self.authorization=authorization;self.root=Path(root);self.catalog=read(authorization['catalog'])
        self.leases={};self.inventories={};self.publications={}

    def acquire(self,nodes):
        fleet=self.authorization['fleets'][str(nodes)];path=Path(fleet['lease_state']).expanduser().resolve()
        with cloud.lease_lock(path):
            if not path.exists():cloud.save(path,{'run_id':uuid.uuid4().hex[:16],'plan':cloud.validate_plan(read(fleet['lease_plan']))})
        lease=cloud.Lease(path);self.leases[nodes]=lease
        if lease.state.get('closed'):raise ValueError('closed fleet cannot be reopened; authorize a new lease identity')
        if not lease.state.get('batches') or any('ids' not in b for b in lease.state['batches']):lease.launch(nodes)
        deadline=time.monotonic()+600
        while time.monotonic()<deadline:
            instances=lease.refresh()
            if len(instances)==nodes and all(i['Status']=='Running' and i.get('PublicIpAddress',{}).get('IpAddress') for i in instances):break
            time.sleep(5)
        else:raise TimeoutError('owned fleet did not become ready')
        lease.peers();ssh=fleet['ssh'];known=Path(ssh['known_hosts_file']).expanduser().resolve()
        hosts=[]
        for i,item in enumerate(sorted(instances,key=lambda r:r['InstanceId'])):
            public=item['PublicIpAddress']['IpAddress'][0];private=item['VpcAttributes']['PrivateIpAddress']['IpAddress'][0]
            host={'replica':i,'instance_id':item['InstanceId'],'region':lease.plan['region'],
                'ssh':ssh['user']+'@'+public,'advertised':private+':8000','control_port':8001,
                'identity_file':str(Path(ssh['identity_file']).expanduser().resolve()),'known_hosts_file':str(known),
                'python_executable':ssh['python_executable'],'network_interface':ssh['network_interface'],
                'budget':{'cpus':[0,1,2,3],'memory_bytes':16*1024**3,'swap_bytes':0,'enforcement':'dedicated_host'}}
            hosts.append(host)
        if ssh['host_key_policy']=='first-use-owned-address':
            known.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            if not known.exists():known.touch(mode=0o600)
            for h in hosts:
                ip=h['ssh'].split('@')[1]
                present=subprocess.run(['ssh-keygen','-F',ip,'-f',str(known)],capture_output=True).returncode==0
                if not present:
                    scan=subprocess.run(['ssh-keyscan','-T','10','-t','ed25519',ip],capture_output=True,text=True,timeout=15,check=True)
                    lines=[line for line in scan.stdout.splitlines() if line.startswith(ip+' ssh-ed25519 ')]
                    if len(lines)!=1:raise ValueError('owned host key capture failed')
                    with known.open('a') as stream:stream.write(lines[0]+'\n')
        inventory={'schema':1,'hosts':hosts};prep.validate_hosts(inventory)
        self.inventories[nodes]=inventory
        prep.json_file(self.root/f'fleet-{nodes}.json',{'inventory':inventory,'known_hosts_sha256':prep.sha(known),
            'host_key_policy':ssh['host_key_policy'],'expires_at':lease.state['expires_at']})
        return inventory

    def remaining(self,nodes):
        lease=self.leases[nodes]
        return (datetime.fromisoformat(lease.state['expires_at'].replace('Z','+00:00'))-datetime.now(timezone.utc)).total_seconds()

    def publish(self,nodes,protocol,*,transfer=None):
        key=(nodes,'common' if protocol in ('delugi','raptr') else protocol)
        if key in self.publications:return self.publications[key]
        selected=self.catalog[key[1]];out=self.root/f'publication-{nodes}-{key[1]}'
        if out.exists():
            record=read(out/('inventory.json' if key[1]=='common' else 'deployment.json'))
            if record.get('status')=='failed':raise ValueError('publication was interrupted; inspect retained evidence before retry')
            if 'unified_archive' in selected:
                import unified_publication
                if record.get('archive_sha256') != selected['sha256']:
                    raise ValueError('cached publication differs from selected Linux archive')
                unified_publication.bound_hosts(record,protocol)
            hosts=record['hosts'] if key[1]=='common' else record['inventory']['hosts']
            fleet=self.inventories[nodes]['hosts']
            fields=('replica','ssh','advertised','instance_id','control_port','network_interface',
                    'known_hosts_file','identity_file','python_executable','budget')
            def placement(items):
                return [[host.get(k) for k in fields] for host in sorted(items,key=lambda h:h['replica'])]
            if placement(hosts)!=placement(fleet):
                raise ValueError('cached publication belongs to a different fleet')
            if key[1]=='common' and hosts:
                publication=read(selected['publication'])
                if any(h['artifact']['archive_sha256']!=publication['sha256'] or
                       h['artifact']['binary_sha256']!=publication['binary_sha256'] for h in hosts):
                    raise ValueError('cached common publication differs from the selected release')
        elif key[1]=='common':
            r=read(selected['publication'])
            record=aliyun_bench.publish(self.inventories[nodes],r['archive'],r['sha256'],r['binary_sha256'],out,
                                        compact=True,transfer=transfer)
        elif 'unified_archive' in selected:
            import unified_publication
            record=unified_publication.publish(self.inventories[nodes],selected['unified_archive'],protocol,out,
                                               expected_sha256=selected['sha256'],transfer=transfer)
        else:
            plan=prep.create_plan(self.inventories[nodes],artifacts=selected['archive'])
            record=prep.execute_plan(plan,out)
        self.publications[key]=record
        return record

    def run(self,resolved,output):
        protocol=resolved['protocol'];published=self.publish(resolved['nodes'],protocol)
        return run_published(resolved,published,output,self.catalog,persist_result=False)

    def release(self,nodes):
        fleet=self.authorization['fleets'][str(nodes)];path=Path(fleet['lease_state']).expanduser().resolve()
        if nodes not in self.leases and not path.exists():return {'closed':True,'never_initialized':True}
        lease=self.leases.get(nodes) or cloud.Lease(path)
        deadline=time.monotonic()+300
        while time.monotonic()<deadline:
            record=lease.destroy()
            if record.get('closed'):return record
            time.sleep(5)
        raise TimeoutError('owned instance deletion is not confirmed; auto-release lease remains in force')


def execute(plan,authorization,output,*,backend_factory=Backend,validate=validate_authorization,minimum_remaining_s=1800,
            refinement_meter=None, trial_admission=None):
    import sweep_results
    contract.validate_plan(plan);bindings=validate(plan,authorization)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True,mode=0o700)
    identity={'plan_sha256':plan['plan_sha256'],'authorization_sha256':contract.digest(authorization),'bindings':bindings}
    policy = None
    if trial_admission is not None:
        identity['trial_budget'] = trial_admission.binding
        policy = trial_admission.binding['monitored_budget']
    if refinement_meter is not None:
        identity['refinement_budget'] = refinement_budget.policy(plan, minimum_remaining_s, policy)
    testbeds = authorization.get('settings', {}).get('testbeds', {})
    required = {str(n):testbeds[str(n)]['bandwidth_test'] for n in plan['config']['committees']
                if 'bandwidth_test' in testbeds.get(str(n), {})}
    deferred = authorization.get('offline_verifiers')
    robustness = contract.publication_schedule(plan['config']) or plan['config'].get('silent_window')
    if robustness and (deferred or authorization.get('kind') in ('uniform-loopback-v1','unshaped-loopback-v1')):
        raise ValueError('WAN robustness requires live collection of native evidence')
    if deferred:
        import offline_campaign
        offline_campaign.validate_schedule(plan)
        if (authorization.get('kind') != 'delugi-fabric-run-v1'
                or authorization['settings']['keep_alive'] is not False
                or set(deferred) != set(plan['config']['protocols'])):
            raise ValueError('offline captures require an owned, terminating Aliyun campaign')
        identity['offline_verifiers'] = deferred
        identity['network_qualification'] = 'skipped-provider-limit-only'
        required = {}
    if required:
        identity['bandwidth_requirements'] = required
    with cloud.lease_lock(output/'campaign'):
        state_path=output/'state.json'
        if state_path.exists():
            state=json.loads(state_path.read_bytes())
            if state['identity']!=identity:raise ValueError('campaign configuration, runtime, artifacts or authorization changed')
        else:
            state={'schema':1,'sweep_schema':1,'refinements':{},'identity':identity,'status':'prepared',
                   'source':authorization.get('kind','compact-campaign'),
                   'rows':[],'fleets':{},'active_trial':None,'comparison_eligible':False}
            if refinement_meter is not None:
                state['refinement_admissions'] = {}
            aliyun_bench.save(output/'plan.json',plan);aliyun_bench.save(state_path,state)
        backend=backend_factory(authorization,output)
        if state['active_trial']:
            # Cleanup is retryable; do not duplicate paid trials after an
            # ambiguous controller failure or reuse a partially collected store.
            active=state['active_trial'];n=active['nodes']
            try:state['fleets'][str(n)]=backend.release(n)
            finally:
                if not any(row['trial_id']==active['trial_id'] for row in state['rows']):
                    state['rows'].append({**active,'status':'interrupted','error':'ambiguous controller exit; no implicit rerun'})
                retain_unrun(state,plan);state['status']='interrupted'
                table(state['rows'],output/'results.csv');aliyun_bench.save(state_path,state)
            raise RuntimeError('previous trial was in flight; fleet cleaned, evidence retained; no implicit rerun')
        # A controller may disappear during the metered probe, or between the
        # final result and teardown. Never replay traffic on ambiguous state.
        for key, fleet in state['fleets'].items():
            if (key in required or deferred) and fleet.get('state') in ('acquiring','active','qualifying'):
                state['fleets'][key] = backend.release(int(key))
                state['status'] = 'interrupted'
                retain_unrun(state,plan)
                table(state['rows'],output/'results.csv')
                aliyun_bench.save(state_path,state)
                raise RuntimeError('interrupted WAN campaign cleaned up without replaying the probe')
        if state['status'] in ('failed','interrupted','awaiting_verification'):
            return state
        if state.get('sweep_schema') != 1:
            if state['status'] in ('completed','completed_with_unrun_cells'):
                return state
            raise ValueError('cannot extend a legacy partial campaign with the sweep executor')
        check_progress(plan,state,output)
        try:
            for n in plan['config']['committees']:
                pending=dispatch_order(plan,state,n,state_path)
                first=next(pending,None)
                if first is None:continue
                state['fleets'][str(n)]={'state':'acquiring'};aliyun_bench.save(state_path,state)
                try:
                    backend.acquire(n)
                    state['fleets'][str(n)]={'state':'active'};aliyun_bench.save(state_path,state)
                    # Publish once, before any measurement, then reuse artifacts.
                    if hasattr(backend, 'publish_all'):
                        backend.publish_all(n, plan['config']['protocols'])
                    else:
                        for p in plan['config']['protocols']:backend.publish(n,p)
                    if str(n) in required:
                        state['fleets'][str(n)] = {'state':'qualifying'}
                        aliyun_bench.save(state_path,state)
                        target = plan['config']['network']['validator_egress_mbps']
                        report = backend.qualify_bandwidth(n, target)
                        if report is None:
                            raise RuntimeError('required bandwidth qualification absent')
                        checks = state.setdefault('bandwidth_checks', [])
                        path = output/'network'/f'bandwidth-{n}-{len(checks)}.json'
                        aliyun_bench.save(path, report)
                        claim = {'nodes':n, 'passed':report['passed'], **file_binding(path)}
                        if required[str(n)].get('diagnostic_only'):
                            claim.update(diagnostic_only=True,
                                         inventory_sha256=contract.digest(backend.inventories[n]))
                        checks.append(claim)
                        state['fleets'][str(n)] = {'state':'active'}
                        aliyun_bench.save(state_path, state)
                        bandwidth_evidence(plan, state, output)
                        if report['passed'] is not True:
                            raise RuntimeError('WAN bandwidth qualification failed before the next trial')
                    for trial in itertools.chain((first,),pending):
                        rate=trial['total_honest_input_tps'] or fault_rate(state['rows'],plan['config'],n)
                        row=dict(trial_row(trial,plan),rate=rate)
                        if row.get('host_vcpus') == 8:
                            row['build_binding_sha256'] = sweep_results.build_digest(state, row['protocol'])
                        measure_cost = refinement_meter is not None and row['phase'] == 'coarse'
                        skip = None
                        if refinement_meter is not None and row['phase'] == 'refined':
                            admissions = state['refinement_admissions']
                            key = refinement_budget.key(plan, row['protocol'], rate)
                            if key not in admissions:
                                previous = max((a['sample'] for a in admissions.values()),
                                               key=lambda a: a['sequence'], default=None)
                                reading = refinement_budget.sample(refinement_meter(), previous)
                                admissions[key] = refinement_budget.project(
                                    plan, state['rows'], rate, reading, int(backend.remaining(n) * 1000),
                                    identity['refinement_budget'], row['protocol'])
                                aliyun_bench.save(state_path, state)
                            skip = admissions[key]['reason']
                        if skip:
                            row.update(status='not_run', error=skip)
                        elif backend.remaining(n)<minimum_remaining_s:
                            raise TimeoutError('lease has insufficient remaining time for preparation, verification, export and cleanup')
                        elif rate is None:
                            row.update(status='not_run',error='no shared accepted healthy input rate; fault cell retained')
                        else:
                            if trial_admission is not None:
                                decision = trial_admission(row, backend.remaining(n))
                                row['admission'] = decision
                                if decision['admitted'] is not True:
                                    # No trial was dispatched. Release in the normal finally
                                    # block and preserve this and later cells as not_run.
                                    row.update(status='not_run', error=decision['reason'])
                                    state['rows'].append(row)
                                    aliyun_bench.save(state_path,state)
                                    raise TimeoutError(decision['reason'])
                            contract.validate_plan(plan)
                            controls=contract.trial_config(plan['config'],trial)
                            resolved=adapters.resolve(controls,trial['protocol'],n,rate,trial['case'])
                            if hasattr(backend, 'local_network'):
                                resolved['effective']['network']=backend.local_network(plan['config'])
                            elif getattr(backend,'unshaped_loopback',False):
                                resolved['effective']['network']={'topology':'loopback','added_one_way_delay_ms':0,
                                    'validator_egress_mbps':None,'source':'explicit unshaped local qualification override'}
                            selected=output/'resolved'/f'{trial["id"]}.json';aliyun_bench.save(selected,resolved)
                            directory=output/'trials'/trial['id']
                            if (directory.parent.is_symlink() or directory.is_symlink()
                                    or directory.exists() or directory.parent.parent != output):
                                raise ValueError('new trial requires a fresh owned directory')
                            state['active_trial']=row;state['status']='running';aliyun_bench.save(state_path,state)
                            if measure_cost:
                                previous = state['rows'][-1]['meter']['after'] if state['rows'] else None
                                before = refinement_budget.sample(refinement_meter(), previous)
                            observed = backend.run(resolved, directory)
                            if deferred and observed.get('status') != 'failed':
                                offline_campaign.seal(plan, state, observed, row, directory)
                                state['rows'].append(row)
                                state['active_trial'] = None
                                aliyun_bench.save(state_path, state)
                                continue
                            path = directory / 'result.json'
                            result, metrics = _analyze_trial(plan, state, observed, row, resolved['effective'], directory)
                            if path.is_symlink():
                                raise ValueError('linked trial result')
                            if path.exists():
                                # Never overwrite a conflicting adapter result.
                                _result_size(path.lstat())
                                if read_trial_result(path, prep.sha(path)) != json.loads(json.dumps(observed, allow_nan=False)):
                                    raise RuntimeError('observed trial result differs from the saved result')
                            if result is not observed or not path.exists():
                                result = _store_or_fail(path, result, row['protocol'], n)
                                if result['status'] == 'failed':
                                    metrics = None
                            _result_size(path.lstat())
                            row.update(status=result['status'], error=result.get('error'),
                                       result=file_binding(path), metrics=metrics)
                        state['rows'].append(row);state['active_trial']=None
                        # A lost post-trial poll stops the sweep, but the verified result
                        # must keep its actual status when failure handling saves the rows.
                        if measure_cost and row.get('result'):
                            row['meter'] = dict(before=before, after=refinement_budget.sample(refinement_meter(), before))
                        aliyun_bench.save(state_path,state);table(state['rows'],output/'results.csv')
                        if row['status'] == 'failed':
                            # Verify both the terminal proof and the hash-bound failure on disk.
                            context = dict(protocol=row['protocol'], case=row['case'])
                            if not isolated_replica_failure(result, n, **context):
                                raise RuntimeError('trial failed; bounded sweep stopped and evidence retained')
                            saved = read_trial_result(path, row['result']['sha256'])
                            if (not isolated_replica_failure(saved, n, **context)
                                    or saved != json.loads(json.dumps(result, allow_nan=False))):
                                raise RuntimeError('failed trial evidence differs from the observed failure')
                            check_trial_environment(plan, state, saved, row)
                        elif row['status'] not in ('completed', 'passed', 'not_run'):
                            raise RuntimeError('unexpected trial status')
                        # SQLite and native journals have now been reduced. Checkpoint
                        # before pruning, and only after failed-trial isolation checks.
                        if row.get('result') and row['status'] != 'not_run':
                            row['retention'] = experiment_retention.finish(
                                directory, report=path, sha256=row['result']['sha256'],
                                isolated_failure=row['status'] == 'failed',
                                **({'keep_measurements':True} if robustness else {}))
                finally:
                    state['fleets'][str(n)]=backend.release(n);aliyun_bench.save(state_path,state)
            if deferred:
                state['status'] = 'awaiting_verification'
            elif any(r['status'] == 'failed' for r in state['rows']):
                state['status'] = 'completed_with_failures'
            else:
                state['status']='completed' if all(r['status'] in ('passed','completed') for r in state['rows']) else 'completed_with_unrun_cells'
        except BaseException as error:
            state.update(status='failed',error=error_summary(error))
            if state['active_trial'] and not any(row['trial_id']==state['active_trial']['trial_id'] for row in state['rows']):
                state['rows'].append({**state['active_trial'],'status':'failed','error':state['error']})
            retain_unrun(state,plan)
        finally:
            table(state['rows'],output/'results.csv')
            aliyun_bench.save(state_path,state)
            if not deferred:
                export(state, output)
        return state


def export(state, output):
    import sweep_results
    plan = read(output/'plan.json')
    state['reports']=sweep_results.export_reports(state,output,plan=plan)
    try:
        from campaign_plot import render
        state['plots']=render(state,output/'figures')
    except ImportError:
        state['plots']={'status':'dependency_missing','next':'install benchmark/requirements-campaign.txt and run scripts/campaign_plot.py on state.json'}
    except Exception as error:state['plots']={'status':'failed','error':str(error)}
    aliyun_bench.save(output/'state.json',state)

"""Shared-service sustained adapters on published, independently owned hosts.

Uses the same workload/verifiers as local runs. Each Raptr host chooses its own
monotonic epoch after the whole committee is ready. Signed configuration files
are never rewritten to make remote evidence look like a local run.
"""
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
import json
from pathlib import Path
import shutil
import time
import uuid

import adaptive_drain
import aliyun_bench as cloud
import common_cloud_worker as worker
import deployment_prepare as prep
import runtime_evidence
import run_raptr_sustained as raptr
import run_sustained as delugi
from remote_deployment import RemoteDeployment
from native_network import NativeNetwork, observed_wan


def network_settings(effective, mode='controlled'):
    result = {'delay_ms': effective['network']['added_one_way_delay_ms'],
              'rate_mbps': effective['network']['validator_egress_mbps']}
    if mode != 'controlled':
        result['mode'] = mode
    observed_wan(result)  # Reject unknown modes or a silently ignored delay.
    return result


def every(hosts, function):
    """Dispatch the whole committee concurrently and inspect every completion."""
    values, errors = {}, {}
    with ThreadPoolExecutor(max_workers=len(hosts)) as pool:
        futures={pool.submit(function,h):h['replica'] for h in hosts}
        for future in as_completed(futures):
            i=futures[future]
            try:values[i]=future.result()
            except Exception as error:errors[i]=f'{type(error).__name__}: {error}'
    return values,errors


def all_ok(hosts, function, label):
    values,errors=every(hosts,function)
    if errors:raise RuntimeError(f'{label}: {errors}')
    return values


class DelugiDeployment(RemoteDeployment):
    """Existing Delugi streaming control plus the shared aggregate egress tree."""
    def __init__(self, inventory):
        super().__init__(inventory)
        self.aggregate=self.inventory['netem']['rate_mbps']
        self.shared_storage=True
    egress_rpc=NativeNetwork.egress_rpc
    configure_network=NativeNetwork.configure_network
    clear_network=NativeNetwork.clear_network

    def evidence_shards(self, origins, snapshots=None, frozen_at=None):
        def invoke(host):
            i = host['replica']
            script = host['artifact']['directory']+'/source/scripts/delugi_origin.py'
            command = [self.remote_python(host), '-B', script, self.remote_directory+'/config.json']
            data = None
            if snapshots is not None:
                command += ['collect', str(i)]
                snapshot = {k:snapshots[i][k] for k in ('load','elapsed_us','executed_count','batch_output_identity')
                            if k in snapshots[i]}
                data = json.dumps(dict(snapshot=snapshot, frozen_at=frozen_at[i]))
            else:
                command += ['verify', str(i), host['binary']['path']]
            return json.loads(self.execute(host, command, input=data, timeout=900).stdout)
        return all_ok([self.hosts[i] for i in origins], invoke, 'Delugi replica evidence')

    def origin_stages(self, origins, snapshots, warmup, duration):
        def collect(host):
            i = host['replica']
            start = snapshots[i]['load']['start_elapsed_us']
            script = host['artifact']['directory']+'/source/scripts/delugi_origin.py'
            command = [self.remote_python(host), '-B', script, self.remote_directory+'/config.json',
                       str(i), str(start+round(warmup*1e6)), str(start+round((warmup+duration)*1e6))]
            report = json.loads(self.execute(host, command, timeout=180).stdout)
            if report['replica'] != i:
                raise ValueError('Delugi stage report belongs to another host')
            return report
        values = all_ok([self.hosts[i] for i in origins], collect, 'local Delugi stage reduction')
        return [values[i] for i in origins]


def run_delugi(resolved, inventory, verifier, output, *, network_mode='controlled'):
    from compact_campaign import delugi_compression, delugi_compact_vote
    from run_network import verify_shared_delugi_build, archive_shared_delugi_build
    from spec_provenance import archive_current_spec as archive_spec, verify_spec_unchanged
    compression=delugi_compression(resolved)
    compact_vote=delugi_compact_vote(resolved)
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    binary=Path(verifier['binary']);receipt=Path(verifier['build_receipt'])
    verify_shared_delugi_build(binary,receipt,delugi.STORAGE_PROFILES[1])
    artifact=archive_shared_delugi_build(binary,receipt,output/'artifact',delugi.STORAGE_PROFILES[1])
    spec=resolved['requested']['specification']
    # This is the selected archived specification, not the current paper draft.
    e=resolved['effective'];hosts=copy.deepcopy(inventory)
    selected=archive_spec(prep.ROOT/spec['manifest'],output/'specification',prep.ROOT/spec['paper_repository'],
                          ordering_mode=e['ordering_mode'],nodes=resolved['nodes'])
    if 'committee' in selected.get('ordering', {}):
        expected = selected['ordering']
        if compact_vote:
            expected = dict(expected, evaluation_role='experimental_compact_vote')
        members = [h['replica'] for h in hosts['hosts']]
        if (sorted(members) != list(range(resolved['nodes']))
                or any(e.get(k) != expected[k] for k in ('committee','resource_profile','history_lag',
                                                        'exclusion','evaluation_role'))):
            raise ValueError('Delugi committee differs from the reviewed extension or inventory')
    hosts['netem']=network_settings(e, network_mode)
    for h in hosts['hosts']:
        h['binary']={'path':h['artifact']['directory']+'/node','sha256':h['artifact']['binary_sha256']}
    case=resolved['case'];fault={}
    if case=='missing-data':fault=dict(fault_replica=0,fault_after=0,fault_duration=e['duration']['measure_s'],fault_peers=[1],
        fault_batches=3,fault_batch_transactions=1,fault_payload_bytes=e['useful_transaction_bytes'])
    result=delugi.run_trial(binary,output/'trial',e['total_honest_input_tps'],0,e['duration']['measure_s'],
        useful_bytes=e['useful_transaction_bytes'],batch_ms=e['batching']['max_wait_ms'],
        max_batch_transactions=e['batching']['max_transactions'],bound_ms=e['timing']['Delta_ms'],
        drain_seconds=e['duration']['drain_s'],nodes=resolved['nodes'],resource_profile=e['resource_profile'],
        global_arrivals=True,silent_first_leader=case=='silent-first-leader',
        causal_trace=e.get('causal_trace'),ordering_mode=e['ordering_mode'],specification=selected,
        proposal_compression=compression,compact_vote=compact_vote,
        storage_profile=delugi.STORAGE_PROFILES[1],
        deployment=DelugiDeployment(hosts),transport=e.get("transport"),
        arrival_queue_capacity=e.get("arrival_queue_capacity",65536),**fault)
    result['artifact']=artifact;result['specification']=selected
    verify_shared_delugi_build(binary,receipt,delugi.STORAGE_PROFILES[1])
    verify_spec_unchanged(selected)
    # archive_spec records its source identities; the campaign also revalidates
    # the selected snapshot before every trial.
    prep.json_file(output/'result.json',result)
    return result


def run_raptr(resolved, inventory, output, connection_factory=cloud.Connection, *, network_mode='controlled',
              log_sample_hosts=None):
    if connection_factory is cloud.Connection:
        with cloud.campaign_connections() as factory:
            return run_raptr(resolved, inventory, output, factory, network_mode=network_mode,
                             log_sample_hosts=log_sample_hosts)
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    hosts=copy.deepcopy(inventory['hosts']);n=resolved['nodes'];e=resolved['effective']
    if len(hosts)!=n or n not in worker.SHARED_COMMITTEES:raise ValueError('exact sustained committee required')
    nonce=uuid.uuid4().hex;root=worker.root_for(nonce)
    case={'missing-data':'missing-payload-recovery'}.get(resolved['case'],resolved['case'])
    sample = runtime_evidence.log_sample(output.name, n, case, log_sample_hosts)
    config=raptr.make_config(root,nodes=n,rate=e['total_honest_input_tps'],duration_ms=e['duration']['measure_s']*1000,
        drain_ms=e['duration']['drain_s']*1000,useful_bytes=e['useful_transaction_bytes'],
        delta_ms=e['timing']['Delta_ms'],case=case,addresses=[h['advertised'] for h in hosts],
        transport=e.get('transport'),node_options=e.get('node_options'))
    config.update(run_id=nonce+nonce,key_directory=str(root/'keys'),output_directory=str(root/'replicas'),
        arm_path=str(root/'arm.json'),addresses=[h['advertised'] for h in hosts],
        deployment_profile=worker.raptr_private_profile(n))
    raw=json.dumps(config,sort_keys=True)+'\n';config_hash=cloud.hashlib.sha256(raw.encode()).hexdigest()
    (output/'config.json').write_text(raw)
    correct=[i for i in range(n) if not (case=='silent-first-leader' and i==1)]
    connections={h['replica']:connection_factory(h) for h in hosts}
    selected=[h for h in hosts if h['replica'] in correct]
    result={'schema':1,'status':'failed','nonce':nonce,'correct_replicas':correct,
        'configuration_sha256':config_hash,'comparison_eligible':False,'cleanup':{}}
    requests={};network=None
    def rpc(h,action,**fields):return connections[h['replica']].rpc({'action':action,'nonce':nonce,**fields})
    try:
        result['preflight']=all_ok(hosts,lambda h:connections[h['replica']].preflight(),'common publication')
        keys=rpc(hosts[0],'keygen',protocol='raptr',artifact=hosts[0]['artifact']['directory'],
            binary_sha256=hosts[0]['artifact']['binary_sha256'],nodes=n,evaluation_profile=worker.COMPACT)
        public=output/'public';public.mkdir(mode=0o700)
        for name in ('committee.json','genesis-ledger.bcs'):(public/name).write_bytes(bytes.fromhex(keys['files_hex'][name]))
        for h in hosts:
            i=h['replica'];a=h['artifact']
            requests[i]={'evaluation_profile':worker.COMPACT,'protocol':'raptr','replica':i,
                'artifact':a['directory'],'binary_sha256':a['binary_sha256'],'config_text':raw,
                'configuration_sha256':config_hash,'budget':h['budget'],'timeout_seconds':600,
                'keys_hex':{name:keys['files_hex'][name] for name in (f'key-{i}.json','committee.json','genesis-ledger.bcs')}}
        # Upload exactly the source-bound helper runtime from the publication;
        # NativeNetwork uses its fixed relative location for calibration tools.
        for h in hosts:
            c=connections[h['replica']]
            c.command([c.python(),'-c',
                'import os,sys;from pathlib import Path;p=Path(sys.argv[1]);p.mkdir(exist_ok=True,mode=0o700);os.symlink(sys.argv[2],p/"controller")',
                str(root),h['artifact']['directory']+'/source'],capture_output=True)
        endpoints=[{'replica':h['replica'],'peer':[{'ip':h['advertised'].rsplit(':',1)[0],
            'port':int(h['advertised'].rsplit(':',1)[1])}]} for h in hosts]
        # NativeNetwork requires declared binary metadata for inventory validation.
        for h in hosts:h['binary']={'path':h['artifact']['directory']+'/node','sha256':h['artifact']['binary_sha256']}
        network=NativeNetwork({'hosts':hosts,'nonce':nonce,'endpoints':endpoints,
            'network':network_settings(e, network_mode)},root,connections)
        result['network']=network.configure_network()
        result['prepared']=all_ok(hosts,lambda h:rpc(h,'prepare',**requests[h['replica']]),'prepare')
        # Do not retain controller copies of private ceremony keys in any receipt.
        for request in requests.values():request.pop('keys_hex',None)
        keys=None
        result['started']=all_ok(hosts,lambda h:rpc(h,'start'),'start')
        def wait_ready(h):
            deadline=time.monotonic()+240
            while time.monotonic()<deadline:
                try:return rpc(h,'ready')
                except Exception:
                    state=rpc(h,'status')
                    if 'resource-summary' in state:raise RuntimeError('replica exited before ready')
                    time.sleep(.2)
            raise TimeoutError('native preparation deadline')
        result['ready']=all_ok(hosts,wait_ready,'committee readiness')
        if case=='silent-first-leader':result['pause']=rpc(hosts[1],'pause')
        result['arm']=all_ok(selected,lambda h:rpc(h,'arm'),'arm')
        if adaptive_drain.enabled('raptr', case, config['drain_ms']/1000):
            result['adaptive_drain'] = adaptive_drain.remote(connections,
                {i: root/'replicas'/f'node-{i}' for i in correct}, config['measurement_duration_ms']/1000+10)
        def completion(h):
            deadline=time.monotonic()+100
            while time.monotonic()<deadline:
                state=rpc(h,'status');summary=state.get('resource-summary')
                if summary:
                    if summary.get('status')!='completed' or not summary.get('cleanup_confirmed'):
                        raise RuntimeError('native sustained completion/cleanup failed')
                    return summary
                time.sleep(.5)
            raise TimeoutError('native measurement/drain did not finish')
        result['completion']=all_ok(selected,completion,'finite completion')
        if 'adaptive_drain' in result:
            import replica_evidence
            auth = all_ok(selected, lambda h:rpc(h, 'verify', local_summary=True), 'Raptr local verification')
            result['authentication'] = auth
            local = [auth[i].pop('local_summary') for i in correct]
            if any(s['config_sha256'] != config_hash or auth[i]['signer'] != i
                   or s['report']['binding'] != auth[i]['receipt_sha256'] for i,s in enumerate(local)):
                raise ValueError('Raptr local verification binding differs')
            stages = [auth[i]['origin_stages'] for i in correct] if config.get('latency_trace') else None
            cohort = replica_evidence.finish(result, [s['report'] for s in local], 'raptr', config['run_id'],
                config['finite_workload']['counts'], config['measurement_duration_ms']*1000,
                config['finite_workload']['useful_bytes'], stages)
            totals = {k:sum(s['counts'][k] for s in local) for k in
                      ('planned','offered','admitted','rejected','cancelled','completed','unfinished','unoffered')}
            result['reduction'] = dict(cohort=cohort, populations=totals,
                per_origin={str(i):s['counts'] for i,s in enumerate(local)},
                traffic={str(i):s['traffic'] for i,s in enumerate(local)})
            result['status'] = 'completed'
            return result
        result['authentication']=all_ok(selected,lambda h:rpc(h,'verify'),'typed receipt verification')
        if case=='silent-first-leader':
            # Reconfirm exact stopped process identity before waking it for cleanup.
            result['pause_at_end']=rpc(hosts[1],'pause')
            result['cleanup'][1]=rpc(hosts[1],'abort')
        if sample is not None:
            result['log_sampling'] = sample
        def collect_host(h):
            i = h['replica']
            omit = sample is not None and i not in sample['selected_replicas']
            return connections[i].collect(nonce, output/f'host-{i}', compact=True,
                                          **runtime_evidence.log_options(omit))
        result['collection']=all_ok(selected,collect_host,'evidence export')
        replicas=output/'replicas';replicas.mkdir()
        for i in correct:
            collected=output/f'host-{i}'/'files'
            if (collected/'config.json').read_bytes()!=raw.encode():raise ValueError('remote signed configuration differs')
            if json.loads((collected/'verification.json').read_text())!=result['authentication'][i]:raise ValueError('verification reply differs from frozen host evidence')
            shutil.copytree(collected/'replicas'/f'node-{i}',replicas/f'node-{i}')
        before=raptr.bound_files(config,correct,replica_directory=replicas)
        result['reduction']=raptr.normalize(config,correct,output,case,replica_directory=replicas,public_directory=public)
        if config.get('latency_trace') is not None:
            from raptr_latency_decomposition import analyze
            result['latency_decomposition']=analyze(output/'config.json',replicas,correct,
                authentication=result['authentication'])
            reports = [result['authentication'][i]['origin_stages'] for i in correct]
            if reports != result['latency_decomposition']['origin_stages']:
                raise ValueError('Raptr replica stage sums differ from authenticated replay')
            result.update(origin_stages=reports, stage_run_id=config['run_id'])
        if before!=raptr.bound_files(config,correct,replica_directory=replicas):raise ValueError('evidence changed during reduction')
        result['evidence']=before;result['status']='completed'
    except BaseException as error:result.update(status='failed',error=f'{type(error).__name__}: {error}')
    finally:
        clean,errors=every(hosts,lambda h:rpc(h,'abort'))
        result['cleanup'].update(clean)
        if errors or any(not row.get('cleanup_confirmed') for row in clean.values()):
            result.update(status='failed',cleanup_errors=errors or {'confirmation':'owned group cleanup missing'})
        if network:
            try:network.clear_network()
            except Exception as error:result.update(status='failed',network_cleanup_error=str(error))
            result['network']=network.network_evidence
        prep.json_file(output/'result.json',result)
    return result

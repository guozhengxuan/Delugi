#!/usr/bin/env python3
"""Bounded independent-process qualification for the two pinned Simple-IT variants.

Uses the native protocol with disclosed TLS, independent ingress and complete
application output adapters. Local measurements are diagnostic, not cloud data.
"""
from __future__ import annotations
import argparse
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import sqlite3
import subprocess
import time

import compact_campaign
import cohort_store
from baselines import autobahn_threshold as threshold, simpleit, simpleit_auth, raptr_artifacts as owned
from baselines.simpleit_remote import signature_mode
from run_raptr_sustained import journal
from run_raptr_shared_local import atomic_json, unused_addresses, clock_us


# Simple-IT, Figs. 2 and 3 (https://arxiv.org/pdf/2606.14404): both
# Opt-RBC variants specify (ds + dt)Δ. Keep the old local replay default.
DEFAULT_ROUND_TIMEOUT_MULTIPLIER = 1
OPT_RBC_ROUND_TIMEOUT_MULTIPLIER = 8
ROUND_TIMEOUT_FIELDS = {'simpleit-mempool':'timeout_delay', 'simpleit-dispersed':'max_header_delay'}


def round_timeout_ms(delta_ms, multiplier):
    compact_campaign.integer(delta_ms,1,60000,'Delta ms')
    compact_campaign.integer(multiplier,1,(2**64-1)//delta_ms,'round timeout multiplier')
    return multiplier * delta_ms


def parameters(variant,nodes,useful_bytes,batch_bytes,delta_ms,*,round_timeout_multiplier=DEFAULT_ROUND_TIMEOUT_MULTIPLIER,
               use_fast_path=None):
    if variant not in ROUND_TIMEOUT_FIELDS or type(nodes) is not int or nodes not in compact_campaign.COMMITTEE_RANGE:
        raise ValueError('explicit supported Simple-IT variant and committee required')
    if use_fast_path is not None:
        if variant != 'simpleit-mempool':
            raise ValueError('use_fast_path is unsupported for Simple-IT Dispersed')
        if use_fast_path is not False:
            raise ValueError('Simple-IT Mempool uses Opt-RBC ordering and only accepts use_fast_path=false')
    for v,lo,hi,name in ((useful_bytes,1,4096,'useful bytes'),(batch_bytes,useful_bytes,16*1024**2,'batch bytes')):
        compact_campaign.integer(v,lo,hi,name)
    wire_size=useful_bytes+52
    cfg={'header_size':(batch_bytes//useful_bytes)*wire_size,'max_header_delay':delta_ms,
         'gc_depth':10000,'sync_retry_delay':delta_ms,'sync_retry_nodes':min(3,nodes-1),
         'batch_size':(batch_bytes//useful_bytes)*wire_size,'tx_size':wire_size,
         'max_batch_delay':5,'f_num':(nodes-1)//3}
    # Only Dispersed uses max_header_delay for round expiration.
    cfg[ROUND_TIMEOUT_FIELDS[variant]]=round_timeout_ms(delta_ms,round_timeout_multiplier)
    if variant=='simpleit-mempool':
        # The native schema requires these inherited Autobahn fields, but
        # the pinned Simple-IT cut path never reads them. Record the inactive
        # flags accurately. CutVote and DECIDE still use the same Opt-RBC gates.
        cfg.update(use_optimistic_tips=False,use_parallel_proposals=True,k=4,
            use_fast_path=False,fast_path_timeout=max(1,delta_ms//2),use_ride_share=False,
            car_timeout=2*delta_ms,simulate_asynchrony=False,asynchrony_start=20000,
            asynchrony_duration=10000,crash_on_proposal=0,crash_duration=0)
    else:
        cfg.update(consensus_only=True,rs_block_size=16384,rs_block_threads=2,crash_on_proposal=0)
    return cfg


def prepare(binary,variant,directory,*,nodes=4,rate=1000,duration_ms=2000,drain_ms=2000,
            useful_bytes=128,batch_bytes=65536,delta_ms=100,case='healthy',addresses=None,run_id=None,public_cli=None,
            round_timeout_multiplier=DEFAULT_ROUND_TIMEOUT_MULTIPLIER,threshold_signatures=False,
            threshold_lanes_only=False,use_fast_path=None,author_collected=False):
    directory=Path(directory).resolve()
    if type(threshold_signatures) is not bool or (threshold_signatures and variant != 'simpleit-mempool'):
        raise ValueError('experimental threshold signatures require Simple-IT Mempool')
    if type(threshold_lanes_only) is not bool or (threshold_lanes_only and not threshold_signatures):
        raise ValueError('the lanes-only control requires --threshold-signatures')
    mode = signature_mode(threshold_signatures, threshold_lanes_only, author_collected)
    compact_campaign.integer(duration_ms,1,60000,'measurement ms')
    compact_campaign.integer(drain_ms,0,15000,'drain ms')
    if case not in ('healthy','empty','silent-first-leader','missing-data'):raise ValueError('unsupported qualification case')
    params=parameters(variant,nodes,useful_bytes,batch_bytes,delta_ms,
                      round_timeout_multiplier=round_timeout_multiplier,use_fast_path=use_fast_path)
    keys=directory/'private-keys'
    if public_cli:
        subprocess.run([str(public_cli),'--protocol',variant,'--keygen',str(keys),'--nodes',str(nodes)],
                       check=True,capture_output=True,timeout=90)
    else:
        keys.mkdir(mode=0o700)
    members=[]
    for i in range(nodes):
        path=keys/f'node-{i}.json'
        if not public_cli: subprocess.run([str(binary),'generate_keys','--filename',str(path)],check=True,capture_output=True,timeout=30)
        path.chmod(0o600);members.append((json.loads(path.read_text())['name'],path))
    # Native Dispersed leader selection sorts keys; the configured IDs follow
    # exactly that same order, including the selected first-round leader (1).
    members.sort(key=lambda entry:base64.b64decode(entry[0],validate=True))
    public=[base64.b64decode(name,validate=True).hex() for name,_ in members]
    addresses=addresses or unused_addresses(nodes*6)
    if len(addresses)!=nodes*6 or len(set(addresses))!=nodes*6:raise ValueError('six distinct role addresses per validator required')
    bls=[]
    if variant=='simpleit-dispersed':
        if not public_cli: subprocess.run([str(binary),'generate_bls_keys','--nodes',str(nodes),'--threshold',str((nodes-1)//3),'--path','bls-x.json'],cwd=keys,check=True,capture_output=True,timeout=60)
        for path in sorted(keys.glob('bls-*')):path.chmod(0o600)
        for i in range(nodes):bls.append(json.loads((keys/f'bls-{i}.json').read_text())['nameg2'])
    authorities={};destinations={}
    for i,(name,_) in enumerate(members):
        a=addresses[i*6:(i+1)*6];destinations[i]=a
        authority={'node_id':i,'stake':1,'consensus':{'consensus_to_consensus':a[0]},
            'primary':{'primary_to_primary':a[1],'worker_to_primary':a[2]},
            'workers':{'0':{'primary_to_worker':a[3],'transactions':a[4],'worker_to_worker':a[5]}}}
        if bls:authority['bls_pubkey_g2']=bls[i]
        authorities[name]=authority
    atomic_json(directory/'committee.json',{'authorities':authorities})
    key_hash = None
    if threshold_signatures:
        key_hash = threshold.generate(binary, directory/'committee.json', keys/'threshold',
                                      schema='simpleit-mempool-threshold-v1')
    atomic_json(directory/'parameters.json',params)
    tls=simpleit_auth.certificates(directory/'private-tls',public,destinations)
    faulty=1 if case=='silent-first-leader' else 0 if case=='missing-data' else None
    correct=[i for i in range(nodes) if i!=faulty]
    allocation=compact_campaign.origin_plan(0 if case=='empty' else rate,duration_ms*1000,nodes,correct)
    run_id=run_id or secrets.token_hex(32);configs=[]
    for i in range(nodes):
        cfg={'schema':1,'run_id':run_id,'id':i,'members':public,'honest_origins':correct,
             'total_rate':allocation['rate_tps'],'duration_ms':duration_ms,'drain_ms':drain_ms,
             'useful_bytes':useful_bytes,'queue_capacity':4096,'journal_limit_bytes':4*1024**3,
             'directory':str(directory/f'observer-{i}'),'arm_path':str(directory/'arm.json'),
             'native_key':str(members[i][1])}
        if key_hash:
            cfg['threshold_public_sha256'] = key_hash
            cfg['threshold_lanes_only'] = threshold_lanes_only
            if author_collected:
                cfg['author_collected'] = True
        if case=='missing-data':cfg['payload_fault']={'source':0,'recipient':1,'initial_headers':3}
        path=directory/f'workload-{i}.json';atomic_json(path,cfg);configs.append(path)
    return {'schema':1,'variant':variant,'run_id':run_id,'nodes':nodes,'correct':correct,
            'ordering_rbc':'opt-rbc',
            **({'use_fast_path':params['use_fast_path']} if variant=='simpleit-mempool' else {}),
            'signature_mode':mode,
            **({'author_collected':True} if author_collected else {}),
            'threshold_lanes_only':threshold_lanes_only,
            'threshold_public_sha256':key_hash,
            'case':case,'parameters':params,'allocation':allocation,'configurations':list(map(str,configs)),
            'tls_configurations':{str(k):str(v) for k,v in tls['configs'].items()},
            'ca_sha256':tls['ca_sha256'],'native_keys':[str(path) for _,path in members],
            'timer_mapping':{'Delta_ms':delta_ms,'round_timeout_multiplier':round_timeout_multiplier,
                             'round_timeout_field':ROUND_TIMEOUT_FIELDS[variant],
                             'native_round_timeout_ms':params[ROUND_TIMEOUT_FIELDS[variant]]},
            'wire_transaction_bytes':useful_bytes+52,'useful_transaction_bytes':useful_bytes}


def verify_and_reduce(binary,run,directory):
    directory=Path(directory);correct=run['correct'];bodies={};verification={};ledgers={}
    fingerprints={}
    observed=correct if run['case']=='silent-first-leader' else list(range(run['nodes']))
    for i in observed:
        root=directory/f'observer-{i}';cfg=json.loads((directory/f'workload-{i}.json').read_text())
        if cfg.get('author_collected',False) is not run.get('author_collected',False):
            raise ValueError('Simple-IT workload certificate collection differs from local run')
        p=subprocess.run([str(binary),'verify_evaluation','--configuration',str(directory/f'workload-{i}.json'),
                          '--directory',str(root)],capture_output=True,text=True,timeout=300)
        (directory/f'verify-{i}.stdout').write_text(p.stdout);(directory/f'verify-{i}.stderr').write_text(p.stderr)
        if p.returncode:raise ValueError(f'native typed evidence verification failed at replica {i}')
        verified=json.loads(p.stdout);verification[str(i)]=verified
        if not verified.get('verified') or verified['last_round']<4:raise ValueError('round-4 application progress not observed')
        body=json.loads((root/'final.json').read_text())['body'];bodies[i]=body
        for name in ('final.json','requests.jsonl','output.jsonl'):
            fingerprints[str((root/name).relative_to(directory))]=owned.sha256(root/name)
        ledgers[i]={'window_start_us':body['epoch_us'],'window_end_us':body['epoch_us']+cfg['duration_ms']*1000,
            'observed_us':body['deadline_us'],'batch_ready_available':True,'batch_ready_precedes_materialization':True,
            'output_index_base':0}
    # Compare the exact application sequence, never a sorted observer view.
    db=sqlite3.connect(directory/'native-prefix.sqlite');db.execute('PRAGMA cache_size=-8192')
    db.execute('CREATE TABLE output(replica INTEGER, ordinal INTEGER, identity TEXT, PRIMARY KEY(replica,ordinal))')
    reports = []
    for i in correct:
        stages = None
        if run['variant'] == 'simpleit-mempool':
            from baselines.simpleit_remote import MempoolStages
            root = directory/f'observer-{i}'
            decisions = root/'decisions.jsonl'
            if decisions.is_file():
                fingerprints[str(decisions.relative_to(directory))] = owned.sha256(decisions)
            stages = MempoolStages(i, run['run_id'], journal(decisions) if decisions.is_file() else ())
            for request in journal(root/'requests.jsonl', max_line=16384):
                stages.request(request)
        for row in journal(directory/f'observer-{i}'/'output.jsonl'):
            if stages is not None:
                stages.output(row)
            key=hashlib.sha256(json.dumps([row['round'],row['header'],row['native_header_bincode_hex']],separators=(',',':')).encode()).hexdigest()
            db.execute('INSERT INTO output VALUES (?,?,?)',(i,row['ordinal'],key))
        if stages is not None:
            reports.append(stages.report(bodies[i]))
    mismatch=db.execute('SELECT ordinal FROM output GROUP BY ordinal HAVING count(DISTINCT identity)>1 LIMIT 1').fetchone()
    db.commit();db.close()
    if mismatch:raise ValueError(f'raw application prefixes diverge at ordinal {mismatch[0]}')
    def rows(i,stream):
        if stream=='requests':
            for row in journal(directory/f'observer-{i}'/'requests.jsonl',max_line=16384):
                yield {k:row[k] for k in ('origin','sequence','request_id','useful_bytes','scheduled_us','admitted_us','batch_ready_us','materialized_us')} | {'rejected_us':row['rejected_us'] or row['cancelled_us']}
        elif stream=='outputs':
            ordinal=0
            for row in journal(directory/f'observer-{i}'/'output.jsonl'):
                for tx in row['transactions']:
                    if tx['first_seen']:
                        yield {'request_id':tx['request_id'],'origin':tx['origin'],'sequence':tx['sequence'],
                            'useful_bytes':run['useful_transaction_bytes'],'output_index':ordinal,'materialized_us':row['materialized_us']}
                        ordinal+=1
        elif stream!='batches':raise ValueError('unknown cohort stream')
    database=cohort_store.CohortDatabase(directory/'cohorts.sqlite',ledgers)
    try:
        database.ingest(rows);metrics=database.summarize(correct_replicas=correct,deadline_ms=1000)
    finally:database.close()
    if any(owned.sha256(directory/path)!=digest for path,digest in fingerprints.items()):raise ValueError('evidence changed during reduction')
    recovery=None
    if run['case']=='missing-data':
        omitted={e['header']:e for e in bodies[0]['payload_fault']['events'] if e['kind']=='initial_header_withheld'}
        if not omitted:raise ValueError('payload omission hook did not fire')
        repaired={e['header']:e for e in bodies[1]['payload_fault']['events'] if e['kind'] in ('repair_received','reconstructed') and e['header'] in omitted}
        delivered={row['header']:row['materialized_us'] for row in journal(directory/'observer-1/output.jsonl') if row['header'] in omitted}
        if not set(omitted)<=set(repaired)&set(delivered):raise ValueError('omitted native payloads lack repair/materialization evidence')
        recovery={'omitted':omitted,'native_repair':repaired,'target_materialized_us':delivered}
    result={'schema':1,'typed_native_verification':verification,'prefix_agreement':True,'payload_recovery':recovery,
        'population':{str(i):bodies[i]['populations'] for i in correct},'metrics':metrics,'evidence':fingerprints,
        'comparison_eligible':False,'boundary':'origin monotonic independent scheduled arrival to complete native-header materialization',
        'remaining_gates':['native certificate/fallback adversarial qualification','Linux release/resource/network/observer qualification']}
    if reports:
        from stage_summary import merge
        merge(reports, run['variant'], run['run_id'], correct, expected=metrics)
        result.update(origin_stages=reports, stage_run_id=run['run_id'])
    if all('traffic' in body for body in bodies.values()):
        result['traffic']={'replicas':{str(i):body['traffic'] for i,body in bodies.items()},
            'measurement_written_bytes':sum(body['traffic']['counters']['window_written_bytes'] for body in bodies.values()),
            'measurement_read_bytes':sum(body['traffic']['counters']['window_read_bytes'] for body in bodies.values()),
            'scope':'successful underlying TCP bytes in exact origin-local measurement windows; includes TLS and native ACKs',
            'shutdown_tail_included':False}
    atomic_json(directory/'reduction.json',result);return result


def public_configuration(run, directory):
    replicas = []
    for i in range(run['nodes']):
        workload = Path(run['configurations'][i])
        replicas.append({'workload': str(workload), 'workload_sha256': owned.sha256(workload),
                         'tls': run['tls_configurations'][str(i)], 'key': run['native_keys'][i],
                         'store': str(directory/f'store-{i}'), 'output': str(directory/f'observer-{i}')})
    observers = run['correct'] if run['case']=='silent-first-leader' else list(range(run['nodes']))
    index = {'schema':1, 'protocol':run['variant'], 'run_id':run['run_id'], 'observers':observers}
    config = directory/'public-config.json'
    archive = directory/'public-archive-index.json'
    atomic_json(config,dict(index,committee=str(directory/'committee.json'),
                            parameters=str(directory/'parameters.json'),replicas=replicas))
    atomic_json(archive,index)
    return config,archive


def role_fields(committee):
    """Return mutable address fields in native node-id order, independent of key order."""
    members = sorted(committee['authorities'].values(), key=lambda m: m['node_id'])
    rows = []
    for i, member in enumerate(members):
        if member['node_id'] != i or set(member['workers']) != {'0'}:
            raise ValueError('unexpected Simple-IT member or worker set')
        groups = (member['consensus'], member['primary'], member['workers']['0'])
        fields = [(group, field) for group in groups for field in sorted(group)]
        if len(fields) != 6:
            raise ValueError('expected six Simple-IT addresses per member')
        rows.append(fields)
    return rows


def route_configurations(run, directory, committee, config, proxy):
    """Map each proxy listener to the original TLS certificate, without direct remote aliases."""
    configs = []
    digests = {}
    for i, routes in enumerate(proxy.routes):
        routed = copy.deepcopy(committee)
        tls_path = Path(run['tls_configurations'][str(i)])
        tls = json.loads(tls_path.read_text())
        peers = tls['destinations']
        destinations = {}
        for fields, row in zip(role_fields(routed), routes, strict=True):
            for (group, field), address in zip(fields, row, strict=True):
                destinations[address] = peers[group[field]]
                group[field] = address
        if len(destinations) != len(peers):
            raise ValueError('incomplete Simple-IT TLS routing')
        tls['destinations'] = destinations
        atomic_json(tls_path, tls)
        tls_path.chmod(0o600)
        path = directory / f'committee-{i}.json'
        atomic_json(path, routed)
        files = [path, tls_path]
        if config is not None:
            local = json.loads(config.read_text())
            local['committee'] = str(path)
            path = directory / f'public-config-{i}.json'
            atomic_json(path, local)
            files.append(path)
        configs.append(path)
        digests.update({str(p.relative_to(directory)): owned.sha256(p) for p in files})
    run['route_config_sha256'] = digests
    return configs


def threshold_metrics(directory, run, members):
    key_hash = run['threshold_public_sha256']
    if threshold.public_hash(directory) != key_hash:
        raise ValueError('Simple-IT threshold commitments changed')
    rows = {str(i): threshold.metrics(directory/f'threshold-{i}', member, key_hash)
            for i, member in enumerate(members)}
    return summarize_threshold(rows, run)


def summarize_threshold(rows, run):
    """Apply the same operation checks to local and remote native counters."""
    replicas = {str(i) for i in range(run['nodes'])}
    # The remote supervisor excludes the first leader stopped at readiness.
    # The local runner also collects that replica's startup snapshot.
    if set(rows) != replicas and not (run['case'] == 'silent-first-leader' and set(rows) == replicas - {'1'}):
        raise ValueError('Simple-IT threshold counters must cover every running validator')
    summary = threshold.summarize(rows, [], run['threshold_public_sha256'])
    summary['phase_mapping'] = {
        'availability': 'floor(n/3)+1 native lane certificate',
        'prepare': 'n-f lane advancement and cut votes, distinct statements',
        'fast': ('unused, n=50 selection shares n-f advancement' if run['nodes']==50 else
                 '2f+1 lane selection only when different from n-f'),
        'confirm': 'DECIDE',
    }
    lanes_only = run.get('threshold_lanes_only', False)
    author = run.get('author_collected', False)
    mode = signature_mode(run.get('threshold_signatures', True), lanes_only, author)
    if run.get('signature_mode', mode) != mode:
        raise ValueError('Simple-IT threshold counters differ from requested signature mode')
    if lanes_only:
        summary['phase_mapping'].update(prepare='n-f lane advancement', confirm='native DECIDE without BLS')
        if any(summary['phases']['confirm'].values()):
            raise ValueError('unexpected DECIDE threshold work in a lanes-only run')
    required = [] if lanes_only else ['prepare', 'confirm']
    if author:
        summary['phase_mapping'].update(prepare='n-f author-collected lane certificate',
                                        availability='unused', fast='unused')
        for phase in ('availability', 'fast'):
            if any(summary['phases'][phase].values()):
                raise ValueError(f'unexpected {phase} threshold work in an author-collected run')
        if run['case'] != 'empty':
            required.append('prepare')
    elif run['case'] != 'empty':
        required.append('availability')
        if lanes_only:
            required.append('prepare')
        # The n=50 extension binds tip selection to the 34-share advancement key.
        if run['nodes'] == 50 and any(summary['phases']['fast'].values()):
            raise ValueError('unexpected legacy 33-share selection in n=50 profile')
        if run['nodes'] != 50 and (run['nodes'] - 1) % 3:
            required.append('fast')
    for phase in required:
        for op in threshold.OPS:
            if not summary['phases'][phase][op]:
                raise ValueError(f'Simple-IT lacks a successful threshold {phase} {op}')
    return summary


def execute(receipt,variant,directory,*,source_build=False,uniform_delay_ms=None,uniform_egress_mbps=None,
            wan_ring=None,**options):
    import uniform_replay
    model = None
    if wan_ring is not None:
        import simpleit_wan
        if uniform_delay_ms is not None or variant != 'simpleit-mempool':
            raise ValueError('WAN ring requires Mempool without an additional uniform delay')
        model = simpleit_wan.replay_model(wan_ring, options.get('nodes', 4))
    replay = uniform_replay.enabled(0 if model else uniform_delay_ms, uniform_egress_mbps)
    proxy = config = None
    public_cli = None
    if source_build:
        from counterpart_artifacts import verify_receipt
        artifacts,build=verify_receipt(receipt,variant)
        binary,public_cli=artifacts['node'],artifacts['cli']
    else:
        binary,build=simpleit.verify_build(receipt,variant)
    directory=Path(directory).resolve();directory.mkdir(parents=True,exist_ok=False)
    record={'schema':1,'status':'preparing','build':build,'cleanup':[],'comparison_eligible':False}
    children=[];started=time.monotonic()
    try:
        run=prepare(binary,variant,directory,public_cli=public_cli,**options);record['run']=run
        members = sorted(json.loads((directory/'committee.json').read_bytes())['authorities'],
                         key=threshold.authority)
        if public_cli:
            config,archive=public_configuration(run,directory)
        if replay:
            committee = json.loads((directory / 'committee.json').read_text())
            roles = [[group[field] for group, field in row] for row in role_fields(committee)]
            if model:
                record['wan_model'] = model
                proxy = uniform_replay.start_matrix_roles(roles, model['matrix_ms'], uniform_egress_mbps)
            else:
                proxy = uniform_replay.start_roles(roles, uniform_delay_ms, uniform_egress_mbps)
            routed = route_configurations(run, directory, committee, config, proxy)
        atomic_json(directory/'resolved.json',run)
        for i in range(run['nodes']):
            env={k:v for k,v in os.environ.items() if k in owned.ENV_KEYS}
            if run['threshold_public_sha256']:
                env.update(threshold.primary_environment(directory, directory/'private-keys/threshold',
                                                         members[i], directory/f'threshold-{i}'))
            env.update(DELUGI_SIMPLEIT_TLS=run['tls_configurations'][str(i)],DELUGI_SIMPLEIT_WORKLOAD=run['configurations'][i],TOKIO_WORKER_THREADS='2')
            log=(directory/f'node-{i}.log').open('xb')
            command=[str(binary),'-vv','run','--edkeys',run['native_keys'][i],'--committee',str(directory/'committee.json'),
                     '--parameters',str(directory/'parameters.json'),'--store',str(directory/f'store-{i}'),'primary']
            if public_cli:
                command=[str(public_cli),'--protocol',variant,'--config',str(routed[i] if replay else config),'--id',str(i)]
            elif replay:
                command[command.index('--committee') + 1] = str(routed[i])
            process=subprocess.Popen(command,cwd=directory,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
            group=owned.OwnedGroup(process);children.append((i,process,group,log));group.verify_start()
        def check():
            rss=0
            for i,p,g,log in children:
                if p.poll() is not None:raise RuntimeError(f'replica {i} exited before freeze: {p.returncode}')
                rss+=sum(row['rss_bytes'] for row in g.members())
                if Path(log.name).stat().st_size>256*1024**2:raise RuntimeError('process log guard reached')
            if rss>12*1024**3 or time.monotonic()-started>600:raise RuntimeError('local resource guard reached')
            return rss
        ready_deadline=time.monotonic()+60
        while not all((directory/f'observer-{i}'/'ready.json').is_file() for i in range(run['nodes'])):
            check()
            if time.monotonic()>ready_deadline:raise TimeoutError('native readiness timeout')
            time.sleep(.05)
        if run['case']=='silent-first-leader':
            children[1][2].send(signal.SIGSTOP);time.sleep(.02)
            if not any(r['pid']==children[1][1].pid and r['state'].startswith(('T','t')) for r in children[1][2].members()):raise ValueError('silent leader stop unconfirmed')
            record['silent_leader']={'replica':1,'stopped_us':clock_us()}
        epoch=clock_us()+500000
        atomic_json(directory/'arm.json',{'run_id':run['run_id'],'epoch_us':epoch})
        run_deadline=time.monotonic()+(options.get('duration_ms',2000)+options.get('drain_ms',2000))/1000+30
        observed=run['correct'] if run['case']=='silent-first-leader' else list(range(run['nodes']))
        with (directory/'resources.jsonl').open('x') as log:
            while not all((directory/f'observer-{i}'/'final.json').is_file() for i in observed):
                if (run['case']=='healthy' and options.get('drain_ms') == 5000 and
                        'drain_release' not in record):
                    import adaptive_drain
                    if adaptive_drain.poll([directory/f'observer-{i}' for i in observed]):
                        record['drain_release'] = True
                rss=check();log.write(json.dumps({'sample_us':clock_us(),'owned_rss_bytes':rss})+'\n');log.flush()
                if time.monotonic()>run_deadline:raise TimeoutError('native final receipts timeout')
                time.sleep(.2)
        if 'silent_leader' in record:
            if not any(r['pid']==children[1][1].pid and r['state'].startswith(('T','t')) for r in children[1][2].members()):raise ValueError('leader resumed during observation')
            record['silent_leader']['observation_end_us']=clock_us()
        record['status']='frozen'
    except BaseException as error:record.update(status='failed',error=f'{type(error).__name__}: {error}')
    finally:
        for i,p,g,log in reversed(children):
            clean=g.cleanup(3);log.close();record['cleanup'].append({'replica':i,**clean})
            if clean['status']!='completed':record.update(status='failed',error='owned process cleanup failed')
        if proxy is not None:
            try:
                active = run['correct'] if run['case'] == 'silent-first-leader' else range(run['nodes'])
                record['proxy'] = uniform_replay.finish(proxy, directory, active)
                if model and record['proxy']['delay_matrix_ms'] != model['matrix_ms']:
                    raise ValueError('forwarded delays differ from the requested WAN model')
            except Exception as error:
                record.update(status='failed', proxy_error=f'{type(error).__name__}: {error}')
                record.setdefault('error', record['proxy_error'])
    try:
        if record['status']=='frozen':
            if run['threshold_public_sha256']:
                record['threshold_metrics'] = threshold_metrics(directory, run, members)
            record['reduction']=verify_and_reduce(binary,record['run'],directory)
            if public_cli:
                args=[str(public_cli),'--protocol',variant,'--config',str(config),'--verify-workload-archive',str(archive)]
                result=subprocess.run(args,check=True,capture_output=True,text=True,timeout=300)
                record['public_archive']=json.loads(result.stdout)
                if not record['public_archive'].get('verified'):
                    raise ValueError('public archive verification failed')
                verify_receipt(receipt,variant)
            else:
                simpleit.verify_build(receipt,variant)
            if 'origin_stages' in record['reduction']:
                record.update(origin_stages=record['reduction']['origin_stages'], stage_run_id=run['run_id'])
            record['status']='completed'
    except BaseException as error:record.update(status='failed',error=f'{type(error).__name__}: {error}')
    record['elapsed_seconds']=time.monotonic()-started;atomic_json(directory/'manifest.json',record)
    return record


def main():
    import uniform_replay
    p=argparse.ArgumentParser(description=__doc__)
    uniform_replay.add_arguments(p)
    p.add_argument('--wan-ring', type=Path,
                   help='Local Mempool replay from regional placement and raw TCP echo rings. '
                        'Requires --uniform-egress-mbps. Missing region pairs are estimated.')
    p.add_argument('--variant',required=True,choices=('simpleit-mempool','simpleit-dispersed'))
    p.add_argument('--threshold-signatures', action='store_true',
                   help='Experimental BLS-authenticated Mempool votes, requires the unified build')
    p.add_argument('--threshold-lanes-only', action='store_true',
                   help='With --threshold-signatures, authenticate only dissemination votes')
    p.add_argument('--author-collected', action='store_true',
                   help='Collect one n-f dissemination certificate at each header author. '
                        'Requires --threshold-signatures and --threshold-lanes-only.')
    p.add_argument('--no-fast-path', dest='use_fast_path', action='store_false', default=None,
                   help='Require Mempool with Autobahn fast consensus disabled. Simple-IT uses Opt-RBC.')
    receipt_group=p.add_mutually_exclusive_group(required=True)
    receipt_group.add_argument('--build-receipt',type=Path)
    receipt_group.add_argument('--source-build-receipt',type=Path)
    p.add_argument('--output',required=True,type=Path)
    p.add_argument('--nodes',type=int,choices=compact_campaign.COMMITTEE_RANGE,default=4);p.add_argument('--rate',type=int,default=1000)
    p.add_argument('--duration-ms',type=int,default=2000);p.add_argument('--drain-ms',type=int,default=2000)
    p.add_argument('--useful-bytes',type=int,default=128);p.add_argument('--batch-bytes',type=int,default=65536)
    p.add_argument('--delta-ms',type=int,default=100);p.add_argument('--case',choices=('healthy','empty','silent-first-leader','missing-data'),default='healthy')
    p.add_argument('--round-timeout-multiplier',type=int,default=DEFAULT_ROUND_TIMEOUT_MULTIPLIER,
                   help='Round timeout in multiples of Δ (default %(default)s for legacy replay, '
                        f'{OPT_RBC_ROUND_TIMEOUT_MULTIPLIER} for the Opt-RBC paper timer in both variants)')
    a=vars(p.parse_args());source=a.pop('source_build_receipt');receipt=a.pop('build_receipt') or source;variant=a.pop('variant');directory=a.pop('output')
    if a['use_fast_path'] is not None and variant!='simpleit-mempool':
        p.error('--no-fast-path applies only to Simple-IT Mempool')
    if a['author_collected'] and not (variant=='simpleit-mempool' and a['threshold_signatures'] and a['threshold_lanes_only']):
        p.error('--author-collected requires Simple-IT Mempool, --threshold-signatures and --threshold-lanes-only')
    result=execute(receipt,variant,directory,source_build=bool(source),**a)
    print(json.dumps({'status':result['status'],'error':result.get('error'),'manifest':str(directory/'manifest.json')}))
    return 0 if result['status']=='completed' else 1


if __name__=='__main__':raise SystemExit(main())

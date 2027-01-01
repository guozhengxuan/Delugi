"""Principal adapter registry and strict requested/effective configuration resolution.

Common workload and network budgets do not imply identical native services.
Unimplemented knobs are rejected before a build, SSH connection or paid call.
"""
from __future__ import annotations
import copy
from pathlib import Path
import compact_campaign as contract

ROOT=Path(__file__).resolve().parents[1]
NATIVE='compact-n10-n50-v1'


def capabilities(protocol):
    if protocol not in contract.ALL_PROTOCOLS:raise ValueError('unknown principal adapter')
    return {'protocol':protocol,'committee_sizes':list(contract.committee_sizes(protocol)),
        'independent_global_arrivals':True,'measurement_admission_cutoff':True,
        'useful_transaction_bytes':True,'native_timer_mapping':True,
        'batch_byte_target':protocol in ('delugi','simpleit-mempool','simpleit-dispersed','autobahn','autobahn-blips'),
        'batch_wait':protocol in ('delugi','autobahn','autobahn-blips'),
        'proposal_useful_byte_cap':False,'proposal_reference_cap':False,
        'local_runner':{'delugi':'scripts/run_sustained.py','raptr':'scripts/run_raptr_sustained.py',
            'simpleit-mempool':'scripts/run_simpleit_local.py','simpleit-dispersed':'scripts/run_simpleit_local.py',
            'autobahn':'scripts/baselines/autobahn.py','autobahn-blips':'scripts/baselines/autobahn.py','mysticeti-c':'scripts/baselines/mysticeti.py',
            'commit-moonshot':'scripts/run_moonshot_local.py'}[protocol]}


def resolve(config,protocol,nodes,rate,case='healthy', *, local_ports=False):
    publication = config.get('publication_trial')
    if publication is not None:
        base = {k:v for k,v in config.items() if k!='publication_trial'}
        if (not isinstance(publication,dict) or not contract.publication_schedule(base)
                or contract.trial_config(base, publication) != config
                or (protocol,nodes,rate,case) != (publication['protocol'],publication['nodes'],
                                                publication['total_honest_input_tps'],publication['case'])):
            raise ValueError('publication arm differs from the scheduled trial')
        config = base
    arm = config.get('affinity_trial')
    if arm is not None:
        base = {k: v for k, v in config.items() if k != 'affinity_trial'}
        if (contract.trial_config(base, arm) != config
                or (protocol,nodes,rate,case) != (arm['protocol'],arm['nodes'],arm['total_honest_input_tps'],arm['case'])):
            raise ValueError('CPU assignment differs from the scheduled trial')
        config = base
    contract.validate(config,
                      local_only_cases=('pause-first-leader','finite-missing-data') if local_ports else ())
    if contract.publication_schedule(config) and publication is None:
        raise ValueError('resolve an explicit publication arm, including controls')
    if config.get('silent_window') and (nodes not in config['committees'] or rate not in config['total_honest_input_tps']):
        raise ValueError('silent window outside the configured workload')
    if protocol not in config['protocols'] or type(nodes) is not int or nodes not in (4,*config['committees']):
        raise ValueError('adapter/committee is outside the selected campaign')
    if case not in ('healthy',*config['fault_cases']):raise ValueError('case is outside the campaign')
    contract.integer(rate,1,500_000,'total honest tx/s')
    cap=capabilities(protocol);batch=config['batching'];proposal=config['proposal_budget']
    options=config['protocol_options'][protocol]
    allowed={'transport','arrival_queue_capacity','resource_profile','causal_trace','ordering_mode','proposal_compression','compact_vote','batching'} if protocol=='delugi' else {'transport','limits','consensus','quorum_store','latency_trace','network_pipeline','output_verification','scheduling','transaction_authentication'} if protocol=='raptr' else {'batching','startup_seconds'}
    if protocol=='commit-moonshot':
        import moonshot_budget
        if case not in ('healthy','silent-first-leader'):
            raise ValueError('Commit Moonshot requires a healthy or silent-first-leader case')
        allowed={'max_block_txs','max_block_bytes','view_timeout_multiplier','max_wire_bytes','transport',
                 'dissemination','forward_interval_ms',*moonshot_budget.LANE_LIMITS}
    if protocol.startswith('simpleit'):
        allowed.add('round_timeout_multiplier')
    if protocol=='simpleit-mempool':
        allowed.update(('threshold_signatures','threshold_lanes_only','author_collected','use_fast_path'))
    if protocol in ('autobahn','autobahn-blips'):
        allowed.update(('fast_path_timeout_ms','view_timeout_ms','threshold_signatures','use_fast_path'))
        if local_ports: allowed.add('leader_pause')
    if protocol=='mysticeti-c':
        allowed.add('leader_timeout_ms')
    if local_ports and protocol=='mysticeti-c':
        allowed=allowed | {'data_omission','enable_synchronizer'}
    if case=='finite-missing-data' and (protocol!='mysticeti-c' or 'data_omission' not in options):
        raise ValueError('finite missing-data requires an explicit Mysticeti-C omission schedule')
    if case=='pause-first-leader' and (protocol not in ('autobahn','autobahn-blips') or 'leader_pause' not in options):
        raise ValueError('finite leader pause requires explicit Autobahn pause timing')
    if set(options)-allowed:raise ValueError('unreviewed or unsupported protocol option: '+str(sorted(set(options)-allowed)))
    from evaluation_parameters import autobahn_fast_path_timeout, mysticeti_leader_timeout, transport
    if 'batching' in options:
        if not isinstance(options['batching'],dict) or set(options['batching'])-{'useful_bytes_target','max_wait_ms'}:raise ValueError('unknown batching override')
        batch=dict(batch,**options['batching'])
        for key,high in (('useful_bytes_target',16*1024**2),('max_wait_ms',60000)):
            if batch[key] is not None:contract.integer(batch[key],1,high,'batching.'+key)
    unsupported=[]
    for value,supported,name in ((batch['useful_bytes_target'],cap['batch_byte_target'],'batch useful-byte target'),
        (batch['max_wait_ms'],cap['batch_wait'],'batch maximum wait'),
        (proposal['useful_bytes'],cap['proposal_useful_byte_cap'],'proposal useful-byte cap'),
        (proposal['max_payload_refs'],cap['proposal_reference_cap'],'proposal reference cap')):
        if value is not None and not supported:unsupported.append(name)
    if unsupported:raise ValueError(protocol+' does not enforce '+', '.join(unsupported)+'; select explicit null for native defaults')
    selected_transport=transport(dict(config.get('shared_transport',{}),**transport(options.get('transport',{})))) if protocol in ('delugi','raptr','commit-moonshot') else None
    useful=config['useful_transaction_bytes'];delta=config['timing']['Delta_ms']
    # A missing-data sender and a stopped leader contribute no honest arrivals.
    faulty=None if case=='healthy' else (0 if case in ('missing-data','finite-missing-data') or protocol in ('delugi','commit-moonshot') else 1)
    origins=[i for i in range(nodes) if i!=faulty or case=='pause-first-leader']
    load_us = (config['duration'].get('warmup_s', 0) + config['duration']['measure_s']) * 1_000_000
    allocation = contract.origin_plan(rate, load_us, nodes, origins)
    effective={'useful_transaction_bytes':useful,'total_honest_input_tps':rate,
        'duration':copy.deepcopy(config['duration']),'network':copy.deepcopy(config['network']),
        'batching':{},'proposal_budget':{'policy':'native; no common cap claimed'},
        'timing':{'Delta_ms':delta},'faulty_identities':[] if faulty is None else [faulty]}
    if protocol == 'simpleit-mempool' and config.get('shared_transport',{}).get('preconnect') is False:
        raise ValueError('unified Simple-IT always preconnects its primary streams')
    if config.get('shared_transport',{}).get('preconnect') and protocol in ('simpleit-mempool','autobahn'):
        effective['preconnect'] = True
    if arm is not None:
        effective['affinity'] = dict(trial_id=arm['id'], trial_vcpus=arm['trial_vcpus'],
                                     config_sha256=contract.digest(config))
    if publication is not None:
        effective['publication_test'] = copy.deepcopy(publication['publication_test'])
        effective['publication_trial_id'] = publication['id']
    if config.get('silent_window'):
        effective['silent_window'] = True
    if 'tcp_window' in config:
        effective['tcp_window'] = contract.tcp_window(config['tcp_window'])
    import adaptive_drain
    if adaptive_drain.enabled(protocol, case, config['duration']['drain_s']):
        effective['drain_policy'] = 'all-origins-complete-or-5s'
        effective['remote_evidence'] = 'replica-local-v1'
    if case=='pause-first-leader':
        pause=options['leader_pause']
        contract.fields(pause,('after_ms','duration_ms'),'leader_pause')
        end=config['duration']['measure_s']*1000
        after=contract.integer(pause['after_ms'],0,end-1,'leader pause start')
        length=contract.integer(pause['duration_ms'],1,end-after,'leader pause duration')
        effective['leader_pause']={'id':1,'after_ms':after,'duration_ms':length,
                                   'honest_origins':'all validators; stopped leader resumes'}
    if protocol=='mysticeti-c' and case in ('missing-data','finite-missing-data'):
        end=config['duration']['measure_s']*1000
        after,length=0,end
        if case=='finite-missing-data':
            omission=options['data_omission']
            contract.fields(omission,('after_ms','duration_ms'),'data_omission')
            after=contract.integer(omission['after_ms'],0,end-2,'omission start')
            length=contract.integer(omission['duration_ms'],1,end-after-1,'finite omission duration')
        effective['data_omission']={'origin':0,'after_ms':after,'duration_ms':length,
                                    'publish_to_replicas':list(range(2,nodes)),'withheld_from':[1]}
    if selected_transport is not None:effective['transport']=selected_transport
    if protocol=='delugi':
        if rate > 25_000 * len(origins):
            raise ValueError('Delugi supports at most 25,000 tx/s per honest origin')
        effective['causal_trace']=options.get('causal_trace')
        if effective['causal_trace'] is not None:
            trace=effective['causal_trace']
            if not isinstance(trace,dict) or set(trace)!={'detail_stride','max_events'}:raise ValueError('invalid causal trace settings')
            contract.integer(trace['detail_stride'],1,2**64-1,'trace stride')
            contract.integer(trace['max_events'],1,10000000,'trace event cap')
        count=(batch['useful_bytes_target']//useful if batch['useful_bytes_target'] is not None else min(128,(256*1024-8)//(useful+60)))
        if not 1<=count<=65536 or count*(useful+60)+8>256*1024:raise ValueError('Delugi batch target exceeds the native256KiB batch envelope')
        effective['batching']={'max_transactions':count,'useful_bytes_target':count*useful,'max_wait_ms':batch['max_wait_ms'] or 10}
        from spec_provenance import PAPER_HISTORY_LAG, RECOVERY_MODES, recovery_timing, compression_profile
        effective.update(compression_profile(options.get('proposal_compression','off')))
        mode=contract.delugi_ordering_mode(options,[nodes])
        effective['ordering_mode']=mode
        if options.get('compact_vote'):
            from spec_provenance import compact_vote_profile, compact_vote_proof
            compact_vote_proof()
            effective.update(compact_vote_profile(True, mode))
        if mode in RECOVERY_MODES:
            effective.update(history_lag=PAPER_HISTORY_LAG,exclusion=RECOVERY_MODES[mode])
            effective['timing'].update(recovery_timing(delta))
        else:
            effective['timing'].update(round_timer_ms=7*delta,catchup_ms=3*delta)
        effective['observation_trigger']='round_entry'
        effective['resource_profile']=options.get('resource_profile','complete-64mib-n50-v1' if nodes==50 else 'complete-32mib-n31-v1')
        if effective['resource_profile'] not in ('legacy-1mib-v1','complete-32mib-n31-v1','complete-64mib-n50-v1'):raise ValueError('unknown Delugi resource profile')
        effective['arrival_queue_capacity']=contract.integer(options.get('arrival_queue_capacity',min(65536,64*1024**2//(useful+60))),1,1000000,'arrival queue capacity')
        if effective['batching']['max_wait_ms']>1000:raise ValueError('Delugi batch wait exceeds the native1000ms envelope')
        if effective['arrival_queue_capacity']*(useful+60)>64*1024**2:raise ValueError('Delugi arrival queue exceeds the native64MiB envelope')
        if nodes>31 and effective['resource_profile']!='complete-64mib-n50-v1':raise ValueError('n=50 requires the complete64MiB resource profile')
        if nodes>7 and effective['resource_profile']=='legacy-1mib-v1':raise ValueError('legacy frame profile cannot hold the complete mandatory proof at this committee')
        if nodes == 50 and mode in RECOVERY_MODES:
            import hashlib
            from spec_provenance import N50_COMMITTEE, require_n50_review, validate_recovery_committee
            manifest = ROOT / config['specification']['manifest']
            require_n50_review(mode, hashlib.sha256(manifest.read_bytes()).hexdigest())
            validate_recovery_committee(nodes, mode, effective['resource_profile'], selected_transport)
            effective.update(committee=N50_COMMITTEE.copy(), evaluation_role='reviewed_n50_extension')
        if effective.get('compact_vote'):
            effective['evaluation_role']='experimental_compact_vote'
        effective['storage']='shared-rocksdb-written-v1; WAL enabled, sync=false; fresh database'
    elif protocol=='raptr':
        effective['storage']='native Quorum Store and consensus storage through shared RocksDB; fresh databases'
        effective['batching']={'policy':'native Quorum Store defaults; effective-profile.json is authoritative'}
        effective['timing']['policy']='native Raptr relationships; effective-profile.json is authoritative'
        from evaluation_parameters import raptr_options
        if 'transaction_authentication' in options:
            from run_raptr_sustained import authentication_fields
            effective.update(authentication_fields(options['transaction_authentication']))
        effective['node_options']=raptr_options({k:options[k] for k in ('limits','consensus','quorum_store','latency_trace','network_pipeline','output_verification','scheduling') if k in options})
        if effective['node_options'].get('quorum_store'):
            effective['batching']={
                'policy':'native Quorum Store with overrides; effective-profile.json is authoritative',
                'overrides':copy.deepcopy(effective['node_options']['quorum_store'])}
    elif protocol.startswith('simpleit'):
        effective['storage']='native RocksDB; fresh database'
        import run_simpleit_local as simpleit
        target=batch['useful_bytes_target'] or 65536
        multiplier=options.get('round_timeout_multiplier',simpleit.DEFAULT_ROUND_TIMEOUT_MULTIPLIER)
        field=simpleit.ROUND_TIMEOUT_FIELDS[protocol]
        native=simpleit.parameters(protocol,nodes,useful,target,delta,round_timeout_multiplier=multiplier)
        effective['batching']={'useful_bytes_target':target//useful*useful,'native_header_bytes':native['header_size'],
            'max_wait_ms':None,'policy':'native proposal production'}
        effective['native_parameters']=native
        effective['timing'].update(round_timeout_multiplier=multiplier,round_timeout_field=field,
            round_timeout_ms=native[field],paper_round_timeout_multiplier=simpleit.OPT_RBC_ROUND_TIMEOUT_MULTIPLIER,
            repair_retry_ms=delta)
        if protocol=='simpleit-mempool':
            from baselines import simpleit_remote
            effective.update(simpleit_remote.profile(options))
    elif protocol in ('autobahn','autobahn-blips'):
        effective['storage']='native primary and worker RocksDB; fresh databases'
        from baselines import autobahn_threshold
        effective['threshold_signatures']=options.get('threshold_signatures', False)
        effective['signature_mode']=autobahn_threshold.mode(effective['threshold_signatures'])
        effective['use_fast_path']=options.get('use_fast_path', True)
        if type(effective['use_fast_path']) is not bool:
            raise ValueError('Autobahn use_fast_path must be a boolean')
        # Native worker counts serialized transaction bytes, including ID metadata.
        count=(batch['useful_bytes_target']//useful if batch['useful_bytes_target'] is not None else None)
        if count==0:raise ValueError('batch target cannot hold a useful transaction')
        effective['batching']={'native_batch_bytes':count*(useful+40) if count else 500000,
            'useful_bytes_target':count*useful if count else None,'max_wait_ms':batch['max_wait_ms'] or 10}
        view=options.get('view_timeout_ms')
        effective['timing'].update(
            timeout_ms=contract.integer(delta if view is None else view,1,2**64-1,'Autobahn view_timeout_ms'),
            fast_path_ms=autobahn_fast_path_timeout(delta,options.get('fast_path_timeout_ms')),
            car_ms=delta,repair_retry_ms=delta)
    elif protocol=='commit-moonshot':
        import moonshot_budget
        f=(nodes-1)//3
        effective.update(implementation='paper-derived Rust', committee={'nodes':nodes,'f':f,'quorum':nodes-f})
        if nodes == 50:
            effective['implementation']='paper-derived Rust with experimental n=50, f=16, q=34 extension'
        effective['storage']='fresh in-memory consensus state; local signed observer files'
        effective['max_wire_bytes']=options.get('max_wire_bytes',moonshot_budget.DEFAULT_WIRE_BYTES)
        effective['batching']={'policy':'transactions included directly in leader block'}
        effective.update(moonshot_budget.dissemination(options))
        effective['proposal_budget'],effective['transport']=moonshot_budget.resolve(
            nodes,useful,options,effective['max_wire_bytes'],selected_transport)
        if effective.get('dissemination')=='simpleit':
            if 'lane_batch_bytes' not in options:
                raise ValueError('Moonshot hybrid campaigns must specify lane_batch_bytes explicitly')
            item=useful+moonshot_budget.REQUEST_IDENTITY_BYTES
            batch_bytes=effective['lane_batch_bytes']
            if (nodes>31 or nodes%3!=1 or case!='healthy' or config['duration']['drain_s']!=5
                    or batch_bytes<item or batch_bytes//item*(item+8)+256>effective['max_wire_bytes']
                    or effective['proposal_budget']['max_block_bytes']<nodes*52):
                raise ValueError('Moonshot threshold lanes need a healthy 3f+1 committee up to 31, '
                                 '5 s drain and sufficient batch, cut and wire budgets')
            effective['implementation']='Commit Moonshot + Simple-IT threshold lanes (experimental)'
            effective['batching']={'policy':'signed FIFO batches with two threshold certificates',
                                   'native_batch_bytes':batch_bytes,'max_wait_ms':effective['lane_delay_ms']}
            effective['proposal_budget']={'max_block_bytes':effective['proposal_budget']['max_block_bytes'],
                'unit':'encoded lane references','cut_bytes':52*nodes}
        multiplier=contract.integer(options.get('view_timeout_multiplier',3),1,60_000,'Moonshot view timer multiplier')
        effective['timing'].update(view_timeout_multiplier=multiplier,view_timeout_ms=multiplier*delta)
    else:
        if max(allocation['counts']) > 5_000_000:
            raise ValueError('Mysticeti receipt exceeds 5,000,000 requests per origin')
        effective['storage']='native WAL; fresh directory'
        effective['batching']={'policy':'native blocks with two leaders; ingress wakeup5ms','ingress_wakeup_ms':5}
        effective['timing']['leader_timeout_ms']=mysticeti_leader_timeout(delta,options.get('leader_timeout_ms'))
        setting=options.get('enable_synchronizer',False)
        if type(setting) is not bool:
            raise ValueError('enable_synchronizer must be boolean')
        effective['native_block_fetch']={'enable_synchronizer':setting,'paper_default':False,
                                         'periodic_fetch_strategy_runs':not setting}
    if 'startup_seconds' in options:effective['startup_seconds']=contract.integer(options['startup_seconds'],1,120,'native startup seconds')
    return {'schema':1,'protocol':protocol,'nodes':nodes,'case':case,'requested':copy.deepcopy(config),
        'effective':effective,'allocation':allocation,
        'source':contract.UPSTREAMS[protocol],'comparison_eligible':False}


def resolve_plan(plan):
    """Resolve every adapter before provisioning, including deferred fault cells."""
    result=[]
    for cell in plan['trials']:
        rate=cell['total_honest_input_tps'] or plan['config']['total_honest_input_tps'][0]
        row=resolve(contract.trial_config(plan['config'],cell),cell['protocol'],cell['nodes'],rate,cell['case'])
        if cell['total_honest_input_tps'] is None:row['fault_rate_provisional']=True
        row['trial_id']=cell['id'];result.append(row)
    return result


def local_command(resolved,artifacts,output,*,nodes=None,seconds=60,drain=15,rate=None,uniform=False):
    """Fixed real runner commands. Overrides are diagnostic and recorded by caller."""
    if set(resolved['effective']) & {'silent_window','publication_test'}:
        raise ValueError('use the remote benchmark runner or the separate local robustness fixtures')
    import sys,json
    if 'affinity' in resolved['effective']:
        raise ValueError('per-replica CPU masks require a dedicated Linux supervisor on each host')
    p=resolved['protocol'];e=resolved['effective'];n=resolved['nodes'] if nodes is None else nodes
    contract.integer(seconds,1,60,'diagnostic seconds');contract.integer(drain,0,15,'diagnostic drain')
    r=rate or e['total_honest_input_tps'];u=e['useful_transaction_bytes'];d=e['timing']['Delta_ms']
    if type(n) is not int or n not in contract.committee_sizes(p):
        raise ValueError('unsupported diagnostic committee')
    out=str(Path(output).resolve());base=[sys.executable,str(ROOT/capabilities(p)['local_runner'])]
    case=resolved['case']
    warmup=e['duration'].get('warmup_s',0)
    if warmup and (uniform or p not in ('delugi','commit-moonshot')):
        raise ValueError('this local adapter lacks verified warmup slicing, use the replica-local campaign reducer')
    if e.get('preconnect') and p=='autobahn':
        base+=['--preconnect']
    if uniform:
        if n != 4 or case not in ('healthy', 'silent-first-leader'):
            raise ValueError('uniform replay requires four validators and a supported fault')
        network=e['network']
        delay=network['added_one_way_delay_ms']
        cap=network['validator_egress_mbps']
        if p=='delugi':
            base[1]=str(ROOT/'scripts/run_uniform_delugi.py')
        if p in ('autobahn','autobahn-blips'):
            base+=['--local-replay','uniform','--replay-uniform-delay-ms',str(delay),'--replay-egress-mbps',str(cap)]
            if case=='silent-first-leader':
                base+=['--replay-stress-silent-proxy']
        else:
            base+=['--uniform-delay-ms',str(delay),'--uniform-egress-mbps',str(cap)]
    if p in ('delugi','raptr'):
        base+=['--transport-json',json.dumps(e.get('transport',{}),sort_keys=True)]
        if set(artifacts)!= {'binary','build_receipt'}:raise ValueError('common binary and exact build receipt required')
        if p=='raptr':
            if 'transaction_authentication' in e:
                base += ['--transaction-authentication', e['transaction_authentication']]
            return base+['--node-options-json',json.dumps(e.get('node_options',{}),sort_keys=True),'--binary',artifacts['binary'],'--build-receipt',artifacts['build_receipt'],
                '--nodes',str(n),'--rate',str(r),'--duration-ms',str(seconds*1000),'--drain-ms',str(drain*1000),
                '--useful-bytes',str(u),'--delta-ms',str(d),'--case',{'missing-data':'missing-payload-recovery'}.get(case,case),'--output',out]
        args=base+['--binary',artifacts['binary'],'--shared-build-receipt',artifacts['build_receipt'],'--skip-build',
            '--global-arrivals','--nodes',str(n),'--rate',str(r),'--warmup',str(warmup),'--duration',str(seconds),'--drain',str(drain),
            '--useful-bytes',str(u),'--batch-ms',str(e['batching']['max_wait_ms']),
            '--max-batch-transactions',str(e['batching']['max_transactions']),'--bound-ms',str(d),'--output',out,
            '--spec-snapshot',str(ROOT/resolved['requested']['specification']['manifest']),
            '--storage-profile','shared-rocksdb-written-v1',
            '--resource-profile',e['resource_profile'],'--arrival-queue-capacity',str(e['arrival_queue_capacity']),
            '--paper-repository',str(ROOT/resolved['requested']['specification']['paper_repository'])]
        args+=['--ordering-mode',e['ordering_mode']]
        if contract.delugi_compact_vote(resolved):
            args.append('--compact-vote')
        compression=contract.delugi_compression(resolved)
        if compression!='off':
            args+=['--proposal-compression',compression]
        if e.get('causal_trace') is not None:
            args+=['--causal-trace','--trace-stride',str(e['causal_trace']['detail_stride']),
                   '--trace-max-events',str(e['causal_trace']['max_events'])]
        if case=='silent-first-leader':args+=['--silent-first-leader']
        elif case=='missing-data':args+=['--fault-replica','0','--fault-after','0','--fault-duration',str(seconds),
            '--fault-peers','1','--fault-batches','3','--fault-payload-bytes',str(u)]
        return args
    if p=='commit-moonshot':
        import moonshot_budget
        if set(artifacts)!={'source_build_receipt'}:
            raise ValueError('Commit Moonshot requires a verified in-tree source build')
        if n not in capabilities(p)['committee_sizes']:
            raise ValueError('unsupported committee size for the paper-derived profile')
        (limit,value),=moonshot_budget.native_limit(e['proposal_budget']).items()
        if warmup:
            base+=['--warmup-ms',str(warmup*1000),'--replica-summary']
        forwarding=moonshot_budget.checked_dissemination(resolved)
        if forwarding.get('dissemination')=='simpleit' and not warmup:
            base+=['--replica-summary']
        for key,setting in forwarding.items():
            base+=['--'+key.replace('_','-'),str(setting)]
        return base+['--source-build-receipt',artifacts['source_build_receipt'],'--output',out,
            '--nodes',str(n),'--rate',str(r),'--duration-ms',str(seconds*1000),'--drain-ms',str(drain*1000),
            '--useful-bytes',str(u),'--delta-ms',str(d),'--'+limit.replace('_','-'),str(value),
            '--view-timeout-multiplier',str(e['timing']['view_timeout_multiplier']),
            '--max-wire-bytes',str(e['max_wire_bytes']),'--transport-json',json.dumps(e['transport'],sort_keys=True),'--case',case]
    if p.startswith('simpleit'):
        if set(artifacts) not in ({'build_receipt'}, {'source_build_receipt'}):raise ValueError('exact Simple-IT build receipt required')
        key=next(iter(artifacts))
        if p=='simpleit-mempool':
            base+=['--no-fast-path']
            if e['threshold_signatures']:
                if key!='source_build_receipt':
                    raise ValueError('Simple-IT threshold mempool requires the unified build')
                base+=['--threshold-signatures','--threshold-lanes-only']
                if e.get('author_collected'):
                    base+=['--author-collected']
        return base+['--variant',p,'--'+key.replace('_','-'),artifacts[key],'--output',out,'--case',case,
            '--nodes',str(n),'--rate',str(r),'--duration-ms',str(seconds*1000),'--drain-ms',str(drain*1000),
            '--useful-bytes',str(u),'--batch-bytes',str(e['batching']['useful_bytes_target']),'--delta-ms',str(d),
            '--round-timeout-multiplier',str(e['timing']['round_timeout_multiplier'])]
    integrated = p in ('autobahn','autobahn-blips','mysticeti-c') and set(artifacts)=={'source_build_receipt'}
    if artifacts and not integrated:
        raise ValueError('native runner verifies its pinned cache build provenance; no artifact overrides')
    if p=='autobahn-blips' and not integrated:
        raise ValueError('in-tree Autobahn disruption profile requires a source build receipt')
    args=base+['--population-profile',NATIVE,'--nodes',str(n),'--rate',str(r),'--warmup','0','--duration',str(seconds),
        '--drain',str(drain),'--useful-bytes',str(u),'--bound-ms',str(d),'--output',out]
    if integrated:
        args+=['--source-build-receipt',artifacts['source_build_receipt']]
        if p=='autobahn-blips': args+=['--disruption-artifact']
    if p in ('autobahn','autobahn-blips'):
        args+=['--fast-path' if e['use_fast_path'] else '--no-fast-path']
        if e.get('threshold_signatures'):
            if not integrated:
                raise ValueError('threshold signatures require the in-tree Autobahn build')
            args+=['--threshold-signatures']
        args+=['--batch-bytes',str(e['batching']['native_batch_bytes']),'--ingress-batch-ms',str(e['batching']['max_wait_ms']),
               '--view-timeout-ms',str(e['timing']['timeout_ms']),
               '--fast-path-timeout-ms',str(e['timing']['fast_path_ms'])]
    else:
        args+=['--ingress-batch-ms','5','--leader-timeout-ms',str(e['timing']['leader_timeout_ms'])]
        if e['native_block_fetch']['enable_synchronizer']:
            args+=['--native-synchronizer-setting','true']
    if case=='pause-first-leader':
        if not integrated: raise ValueError('finite native leader mapping requires an in-tree Autobahn build receipt')
        pause=e['leader_pause']
        args+=['--pause-replica',str(pause['id']),'--pause-after',str(pause['after_ms']/1000),
               '--pause-seconds',str(pause['duration_ms']/1000)]
    elif case=='silent-first-leader' and integrated and (p in ('autobahn','autobahn-blips') or (uniform and p=='mysticeti-c')):
        args+=['--silent-first-leader']
    elif case=='silent-first-leader':
        raise ValueError(p+' currently exposes a timed process pause, not an authenticated first-leader startup gate')
    elif case in ('missing-data','finite-missing-data'):
        after, duration = '0', str(seconds)
        if case=='finite-missing-data':
            omission = e['data_omission']
            after, duration = str(omission['after_ms']/1000), str(omission['duration_ms']/1000)
        args+=['--faulty-replica','0','--omit-replica','0','--omission-after',after,'--omission-seconds',duration]
        for i in range(2,n):args+=['--publish-to-replica',str(i)]
    return args

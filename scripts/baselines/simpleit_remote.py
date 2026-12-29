"""Fixed Simple-IT placement through the existing owned native supervisor."""
from __future__ import annotations
import json
import os
from pathlib import Path
import signal
import subprocess
from evidence_progress import replay_seconds
import sys
import tempfile
import time
from baselines import autobahn_threshold as threshold


class MempoolStages:
    """Stream one verified observer. Retain only this origin's completed IDs."""
    def __init__(self, replica, run_id, decisions, *, window_start_us=0):
        from stage_summary import OriginStages
        self.replica = replica
        self.stages = OriginStages("simpleit-mempool", replica, run_id)
        self.window_start_us = window_start_us
        self.pending = {}
        self.cuts = {}
        for event in decisions:
            if event["event"] != "apply":
                continue
            cuts = event["cuts"]
            accepted = event.get("accepted_us", [None] * len(cuts))
            if len(accepted) != len(cuts):
                raise ValueError("Simple-IT timing vector differs from applied cut path")
            # The signed decision replay enforces a single linearized cut per
            # round. A descendant's DECIDE may apply several ancestor cuts.
            for cut, at in zip(cuts, accepted):
                if cut["round"] in self.cuts:
                    raise ValueError("Simple-IT cut applied twice")
                self.cuts[cut["round"]] = (at, event.get("committed_us"))

    def request(self, row):
        if row["origin"] != self.replica:
            raise ValueError("foreign request in Simple-IT origin ledger")
        measured = not self.window_start_us or row["scheduled_us"] >= self.window_start_us
        if row["materialized_us"] is None:
            if measured:
                self.stages.add(row["admitted_us"], None, [None] * 3)
        else:
            key = row["request_id"]
            if key in self.pending:
                raise ValueError("duplicate Simple-IT origin request")
            self.pending[key] = (row["sequence"], row["admitted_us"], row["batch_ready_us"], row["materialized_us"], measured)

    def output(self, row):
        proposal, commit = self.cuts.get(row["round"], (None, None))
        for tx in row["transactions"]:
            if not tx["own_credit"]:
                continue
            key = tx["request_id"]
            if tx["origin"] != self.replica or not tx["first_seen"] or key not in self.pending:
                raise ValueError("invalid Simple-IT origin output credit")
            sequence, admitted, batch, output, measured = self.pending.pop(key)
            if (tx["sequence"], row["materialized_us"]) != (sequence, output):
                raise ValueError("Simple-IT origin materialization differs from output")
            if measured:
                self.stages.add(admitted, output, [batch, proposal, commit])

    def report(self, body=None):
        if self.pending:
            raise ValueError("Simple-IT origin materialization has no output credit")
        report = self.stages.report()
        if body is not None and 'role_timing' in body:
            if body['id'] != self.replica:
                raise ValueError("Simple-IT role timing belongs to another replica")
            report['role_timing'] = body['role_timing']
        return report


def verify_role_binding(body, report):
    """A transferred histogram must be the one in the signed final ledger."""
    if 'role_timing' not in body and 'role_timing' not in report:
        return  # Older observers do not export timing histograms.
    if (not isinstance(body.get('role_timing'), dict)
            or body['role_timing'] != report.get('role_timing')
            or body['id'] != report['replica']):
        raise ValueError('Simple-IT role timing differs from the signed final ledger')


def signature_mode(enabled, lanes_only, author_collected):
    if type(author_collected) is not bool or (author_collected and (enabled is not True or lanes_only is not True)):
        raise ValueError('Simple-IT author_collected requires threshold signatures on lanes only')
    if author_collected:
        return 'simpleit-mempool-author-v1'
    return 'simpleit-mempool-threshold-v1' if enabled else 'native'


def mempool_controls(options):
    """Remote campaigns keep the pinned Opt-RBC ordering signature-free."""
    enabled = options.get('threshold_signatures', False)
    lanes = options.get('threshold_lanes_only', enabled)
    if type(enabled) is not bool or lanes is not enabled:
        raise ValueError('Simple-IT threshold_signatures and threshold_lanes_only must be matching booleans')
    if options.get('use_fast_path', False) is not False:
        raise ValueError('Simple-IT Mempool uses Opt-RBC ordering and only accepts use_fast_path=false')
    controls = dict(threshold_signatures=enabled, threshold_lanes_only=lanes, use_fast_path=False)
    if 'author_collected' in options:
        signature_mode(enabled, lanes, options['author_collected'])
        controls['author_collected'] = options['author_collected']
    return controls


def profile(options):
    controls = mempool_controls(options)
    mode = signature_mode(controls['threshold_signatures'], controls['threshold_lanes_only'],
                          controls.get('author_collected', False))
    return dict(**controls, signature_mode=mode, ordering_rbc='opt-rbc')


def authority(fixture, index):
    # Native identities are sorted *after* generating the key files.
    members = json.loads((fixture/'committee.json').read_bytes())['authorities']
    name = sorted(members, key=threshold.authority)[index]
    if members[name]['node_id'] != index:
        raise ValueError('Simple-IT committee identity differs from configured validator')
    return name


def check_scope(fixture, i, cfg, run):
    """Bind each replica's signed workload policy to the controller's selection."""
    workload = json.loads((fixture/f'workload-{i}.json').read_bytes())
    requested = profile(cfg)
    key_hash = threshold.public_hash(fixture) if requested['threshold_signatures'] else None
    if (run['variant'] != 'simpleit-mempool' or run['case'] != cfg['case']
            or run['nodes'] != len(cfg['counts']) or workload['id'] != i
            or workload['run_id'] != run['run_id']
            or run['signature_mode'] != requested['signature_mode']
            or run['ordering_rbc'] != requested['ordering_rbc']
            or run['use_fast_path'] is not False or run['parameters']['use_fast_path'] is not False
            or json.loads((fixture/'parameters.json').read_bytes()) != run['parameters']
            or run['threshold_lanes_only'] is not requested['threshold_lanes_only']
            or workload.get('threshold_lanes_only',False) is not requested['threshold_lanes_only']
            or run.get('author_collected',False) is not requested.get('author_collected',False)
            or workload.get('author_collected',False) is not requested.get('author_collected',False)
            or run['threshold_public_sha256'] != key_hash or workload.get('threshold_public_sha256') != key_hash):
        raise ValueError('Simple-IT signing scope or ordering policy differs from requested deployment')
    name = authority(fixture, i)
    if workload['members'][i] != threshold.authority(name):
        raise ValueError('Simple-IT workload identity differs from committee')
    return name, key_hash


def generate(protocol,root,ips,binaries,cfg,run_id, *, portable=False):
    from run_simpleit_local import DEFAULT_ROUND_TIMEOUT_MULTIPLIER, prepare, public_configuration
    from run_raptr_shared_local import atomic_json
    root=Path(root);fixture=root/'fixture';fixture.mkdir(mode=0o700)
    addresses=[f'{ip}:{9000+6*i+j}' for i,ip in enumerate(ips) for j in range(6)]
    controls=mempool_controls(cfg) if protocol=='simpleit-mempool' else {}
    if controls.get('threshold_signatures') and 'cli' not in binaries:
        raise ValueError('Simple-IT threshold deployment requires the unified native verifier')
    run=prepare(Path(binaries['node']),protocol,fixture,nodes=len(ips),rate=cfg['rate'],
        duration_ms=round(cfg['duration']*1000),drain_ms=round(cfg['drain']*1000),
        useful_bytes=cfg['useful_bytes'],batch_bytes=cfg['batch_bytes'],delta_ms=cfg['bound_ms'],
        round_timeout_multiplier=cfg.get('round_timeout_multiplier',DEFAULT_ROUND_TIMEOUT_MULTIPLIER),
        case=cfg['case'],addresses=addresses,run_id=run_id+run_id,**controls)
    # Sign the relocatable observer path from the start. Replay must never
    # edit the signed workload or depend on the validator's absolute path.
    if portable:
        for i, path in enumerate(map(Path, run['configurations'])):
            config = json.loads(path.read_bytes())
            config['directory'] = f'fixture/observer-{i}'
            atomic_json(path, config)
    atomic_json(fixture/'remote-run.json',run)
    if controls.get('threshold_signatures'):
        public, _ = public_configuration(run, fixture)
        if portable:
            manifest = json.loads(public.read_bytes())
            for i, replica in enumerate(manifest['replicas']):
                replica.update(workload=f'fixture/workload-{i}.json', output=f'fixture/observer-{i}')
            atomic_json(public, manifest)
    selected=[]
    for i in range(len(ips)):
        tls=fixture/'private-tls'/f'node-{i}'
        selected.append([fixture/'committee.json',fixture/'parameters.json',fixture/'remote-run.json',
            Path(run['native_keys'][i]),Path(run['configurations'][i]),
            *[tls/name for name in ('tls.json','ca.pem','certificate.pem','key.pem')]])
        if controls.get('threshold_signatures'):
            name=authority(fixture,i)
            selected[-1].extend([public, fixture/threshold.PUBLIC,
                threshold.share(fixture/'private-keys/threshold',name)])
    return selected


def run_host(request,root,preflight):
    import remote_native as remote
    root=Path(root);fixture=root/'fixture';cfg=request['settings'];i=request['host']['replica']
    run=json.loads((fixture/'remote-run.json').read_text());config=fixture/f'workload-{i}.json'
    binary=request['host']['native_binaries']['node']['path'];observer=fixture/f'observer-{i}'
    env={k:v for k,v in threshold.clean_environment().items() if not k.startswith(('DELUGI_SIMPLEIT_','BENCHMARK_'))
         and k.lower() not in ('http_proxy','https_proxy','all_proxy')}
    env.update(DELUGI_SIMPLEIT_TLS=run['tls_configurations'][str(i)],DELUGI_SIMPLEIT_WORKLOAD=str(config),TOKIO_WORKER_THREADS=str(cfg['tokio_workers']))
    result={'status':'failed','replica':i,'preflight':preflight,'comparison_eligible':False}
    process=None;events=[];started=time.monotonic();(root/'logs').mkdir()
    try:
        if request['protocol']=='simpleit-mempool':
            name,key_hash=check_scope(fixture,i,cfg,run)
            if key_hash:
                env.update(threshold.primary_environment(fixture,fixture/'private-keys/threshold',
                                                         name,fixture/f'threshold-{i}'))
        with (root/'logs/validator.log').open('xb') as log:
            argv=[binary,'-vv','run','--edkeys',run['native_keys'][i],'--committee',str(fixture/'committee.json'),
                '--parameters',str(fixture/'parameters.json'),'--store',str(root/'store'),'primary']
            # Inherit the resource wrapper's group; it owns every descendant.
            process=subprocess.Popen(argv,cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
            def alive():
                remote.check_startup_abort(root,request)
                if process.poll() is not None:raise RuntimeError('Simple-IT exited before evidence freeze')
                if time.monotonic()-started>2*cfg['startup_seconds']+cfg['duration']+cfg['drain']+10:
                    raise TimeoutError('Simple-IT host lifecycle deadline')
            while not (observer/'ready.json').exists():alive();time.sleep(.02)
            ready=remote.bounded_json(observer/'ready.json')
            if ready.get('pid')!=process.pid or ready.get('id')!=i or ready.get('configuration_sha256')!=remote.prep.sha(config):
                raise ValueError('native readiness process/configuration binding differs')
            stopped=cfg['case']=='silent-first-leader' and i==1
            if stopped:
                os.kill(process.pid,signal.SIGSTOP)
                for _ in range(100):
                    state=Path(f'/proc/{process.pid}/stat').read_text().rsplit(')',1)[1].split()[0]
                    if state in ('T','t'):break
                    time.sleep(.01)
                else:raise RuntimeError('silent leader stop unconfirmed')
                events.append({'event':'leader_stopped_before_arm','replica':i,'monotonic_ns':time.monotonic_ns()})
            remote.publish_startup(root,'readiness.json',remote.startup_identity(request)|{
                'state':'prepared','readiness':{'ready':True,'native':ready,'silent_leader_stopped':stopped}})
            while not (root/'arm.json').exists():alive();time.sleep(.02)
            intent=remote.startup_record(root,'arm.json',request)
            if intent.get('readiness_sha256')!=remote.prep.sha(root/'readiness.json'):raise ValueError('committee arm does not bind readiness')
            epoch=time.clock_gettime_ns(time.CLOCK_MONOTONIC)//1000+1_000_000
            remote.publish_startup(fixture,'arm.json',{'run_id':run['run_id'],'epoch_us':epoch})
            result['epoch_monotonic_ns']=epoch*1000
            deadline=epoch+(round(cfg['duration']*1000)+round(cfg['drain']*1000))*1000
            if stopped:
                while time.clock_gettime_ns(time.CLOCK_MONOTONIC)//1000<deadline:alive();time.sleep(.1)
                result.update(status='completed',silent_leader=True,cohort_excluded=True)
            else:
                while not (observer/'final.json').exists():alive();time.sleep(.05)
                # The atomic final file denotes frozen observer state. Stop the
                # native process before offline work; its cleanup is still owned.
                os.kill(process.pid,signal.SIGSTOP)
                if request.get('defer_verification'):
                    remote.proofs.await_stopped([process])
                    # Never resume a frozen writer before the transfer.
                    process.kill()
                    process.wait(timeout=5)
                    result['status'] = 'captured'
                else:
                    verify_frozen(root, request, result)
    except BaseException as error:
        result.update(status='failed',error=f'{type(error).__name__}: {error}')
        # Inspect before our own cleanup signals. A replay failure of a frozen
        # but live validator must not count as a crashed replica.
        if process is not None and (code := process.poll()) not in (None, 0):
            result['native_exit_codes'] = {'validator': code}
    finally:
        if process is not None and process.poll() is None:
            os.kill(process.pid,signal.SIGCONT);process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
        (root/'host-events.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in events))
        remote.prep.json_file(root/'result.json',result)
    return 0 if result['status'] in ('completed', 'captured') else 1


def verify_frozen(root, request, result):
    """Replay the immutable signed ledgers on the worker or after teardown."""
    import remote_native as remote
    from baselines import native_cohort_store
    from run_raptr_sustained import journal
    fixture = root/'fixture'
    cfg = request['settings']
    i = request['host']['replica']
    run = json.loads((fixture/'remote-run.json').read_bytes())
    config = fixture/f'workload-{i}.json'
    observer = fixture/f'observer-{i}'
    binary = request['host']['native_binaries']['node']['path']
    epoch = result['epoch_monotonic_ns'] // 1000
    if request['protocol'] == 'simpleit-mempool':
        name, key_hash = check_scope(fixture, i, cfg, run)
    if cfg.get('threshold_signatures'):
        # The unified verifier runs native signed-workload verification
        # and replays the authenticated, signature-free DECIDE transcript.
        ledger = observer/'final.json'
        if request.get('defer_verification'):
            ledger = ledger.relative_to(root)
            replica = json.loads((fixture/'public-config.json').read_bytes())['replicas'][i]
            if (replica['workload'] != f'fixture/workload-{i}.json' or replica['output'] != str(ledger.parent)
                    or replica['workload_sha256'] != remote.prep.sha(config)):
                raise ValueError('Simple-IT public replay paths or workload digest changed')
        result['threshold_metrics']=threshold.metrics(fixture/f'threshold-{i}',name,key_hash)
        command=[request['host']['native_binaries']['cli']['path'],'--protocol',request['protocol'],
                 '--config',str(fixture/'public-config.json'),'--verify-workload-ledger',str(ledger)]
    else:
        command=[binary,'verify_evaluation','--configuration',str(config),'--directory',str(observer)]
    # The embedded transcript checker invokes python3 by name. Bind
    # it to the preflighted interpreter even on hosts whose system
    # python3 predates hashlib.file_digest (Python 3.11).
    with tempfile.TemporaryDirectory(dir=root) as tools:
        verify_env=threshold.clean_environment()
        if cfg.get('threshold_signatures'):
            (Path(tools)/'python3').symlink_to(sys.executable)
            verify_env['PATH']=tools+os.pathsep+verify_env.get('PATH',os.defpath)
        verified=subprocess.run(command,cwd=root,env=verify_env,capture_output=True,text=True,timeout=replay_seconds(cfg))
    (root/'verification.stdout').write_text(verified.stdout);(root/'verification.stderr').write_text(verified.stderr)
    if verified.returncode:raise ValueError('typed native Simple-IT verification failed')
    result['native_verification']=json.loads(verified.stdout)
    proof=result['native_verification']
    if proof.get('verified') is not True or proof.get('id')!=i:
        raise ValueError('Simple-IT verification does not match the running validator')
    if cfg.get('threshold_signatures') and (proof['run_id']!=run['run_id'] or
            proof['variant']!=request['protocol'] or proof['distinct_decide_quorums']<1):
        raise ValueError('Simple-IT DECIDE quorum replay failed')
    body=json.loads((observer/'final.json').read_text())['body']
    # The unified ledger verifier returns DECIDE counts. Preserve the
    # signed population fields used by the remote offered-rate reducer.
    proof['populations']=body['populations']
    stages = None
    if request['protocol'] == 'simpleit-mempool' and i in cfg['correct']:
        if body['run_id'] != request['nonce'] * 2:
            raise ValueError('Simple-IT timing observer belongs to another run')
        decisions = observer/'decisions.jsonl'
        stages = MempoolStages(i, request['nonce'], journal(decisions) if decisions.is_file() else (),
                                window_start_us=epoch+cfg.get('discard_prefix_s', 0)*1_000_000)
    store=native_cohort_store.NativeStore(root/'native-cohort-stage.sqlite',population_profile=cfg.get('population_profile'))
    try:
        store.metadata[i]={'window_start_us':epoch,'window_end_us':epoch+round(cfg['duration']*1e6),
            'observed_us':body['deadline_us'],'batch_ready_available':True,'batch_ready_precedes_materialization':True,'output_index_base':0}
        for row in journal(observer/'requests.jsonl',max_line=16384):
            if stages is not None:
                stages.request(row)
            store.put(i,'requests',{k:row[k] for k in ('origin','sequence','request_id','useful_bytes','scheduled_us','admitted_us','batch_ready_us','materialized_us')}|{'rejected_us':row['rejected_us'] or row['cancelled_us']})
        ordinal=last_round=0
        for row in journal(observer/'output.jsonl'):
            if stages is not None:
                stages.output(row)
            last_round=row['round']
            seen=[tx for tx in row['transactions'] if tx['first_seen']]
            if seen:
                store.put(i,'batches',{'exact_batch_id':row['header'],'payload_bytes':len(bytes.fromhex(row['native_header_bincode_hex'])),'materialized_us':row['materialized_us']})
            for tx in seen:
                store.put(i,'outputs',{'request_id':tx['request_id'],'origin':tx['origin'],'sequence':tx['sequence'],
                    'useful_bytes':cfg['useful_bytes'],'output_index':ordinal,'exact_batch_id':row['header'],'materialized_us':row['materialized_us']});ordinal+=1
        if last_round<4:raise ValueError('native round-4 progress absent')
        proof['last_round']=last_round
        if stages is not None:
            result['origin_stages'] = stages.report(body)
        archive=store.archive(root/'cohorts')
    finally:store.close()
    result.update(status='completed',traffic=body['traffic'],payload_fault=body['payload_fault'],
        cohort_archive={'path':'cohorts/index.json','sha256':archive.index_sha256,'schema':2},
        evidence_sha256={path:remote.prep.sha(root/path) for path in evidence_files(root,i)})


def evidence_files(root,replica):
    root=Path(root);observer=root/'fixture'/f'observer-{replica}'
    return [str(p.relative_to(root)) for p in [root/'fixture'/f'workload-{replica}.json',
        root/'fixture/remote-run.json',root/'fixture/parameters.json',root/'fixture/committee.json',
        root/'fixture/public-config.json',root/'fixture'/threshold.PUBLIC,
        root/'fixture'/f'threshold-{replica}'/threshold.METRICS,
        *[observer/name for name in ('ready.json','final.json','requests.jsonl','output.jsonl','decisions.jsonl')]] if p.is_file()]


def verify_collected(output,cfg,expected,*,ceremony=None,hosts=None):
    import sqlite3
    import deployment_prepare as prep
    from run_raptr_sustained import journal
    if cfg.get('threshold_signatures'):
        members={str(i) for i in range(len(cfg['counts']))}
        if (not ceremony or set(ceremony)!=members
                or len({r['threshold_public_sha256'] for r in ceremony.values()})!=1
                or len({r['authority'] for r in ceremony.values()})!=len(members)):
            raise ValueError('inconsistent Simple-IT threshold ceremony')
    output=Path(output);db=sqlite3.connect(output/'native-prefix.sqlite')
    db.execute('PRAGMA cache_size=-8192');db.execute('CREATE TABLE output(replica,ordinal,identity,PRIMARY KEY(replica,ordinal))')
    bodies={};counters={};run_id=None
    try:
        for i in sorted(expected):
            root=output/f'host-{i}';result=json.loads((root/'result.json').read_text())
            if hosts is not None and hosts[i]['result']!=result:
                raise ValueError('Simple-IT exported receipt differs from host status')
            if set(result['evidence_sha256'])!=set(evidence_files(root,i)):
                raise ValueError('Simple-IT evidence inventory changed')
            for name,digest in result['evidence_sha256'].items():
                if prep.sha(root/name)!=digest:raise ValueError('collected typed native evidence changed')
            if cfg.get('threshold_signatures'):
                fixture=root/'fixture'
                run=json.loads((fixture/'remote-run.json').read_bytes())
                name,key_hash=check_scope(fixture,i,cfg,run)
                if run_id is None:run_id=run['run_id']
                if (run['run_id']!=run_id or not (fixture/f'observer-{i}/decisions.jsonl').is_file()
                        or not (fixture/'public-config.json').is_file()
                        or ceremony[str(i)]['authority']!=name
                        or ceremony[str(i)]['threshold_public_sha256']!=key_hash):
                    raise ValueError('Simple-IT evidence differs from threshold key ceremony')
                counters[str(i)]=threshold.metrics(fixture/f'threshold-{i}',name,key_hash)
                if counters[str(i)]!=result['threshold_metrics']:
                    raise ValueError('Simple-IT threshold counters changed in transit')
            observer=root/'fixture'/f'observer-{i}';bodies[i]=json.loads((observer/'final.json').read_text())['body']
            if i in cfg['correct']:
                verify_role_binding(bodies[i], result.get('origin_stages', {}))
            for row in journal(observer/'output.jsonl'):
                db.execute('INSERT INTO output VALUES (?,?,?)',(i,row['ordinal'],json.dumps([row['round'],row['header'],row['native_header_bincode_hex']],separators=(',',':'))))
        if db.execute('SELECT ordinal FROM output GROUP BY ordinal HAVING count(DISTINCT identity)>1 LIMIT 1').fetchone():
            raise ValueError('native Simple-IT application prefixes disagree')
        recovery=None
        if cfg['case']=='missing-data':
            missing={e['header'] for e in bodies[0]['payload_fault']['events'] if e['kind']=='initial_header_withheld'}
            repaired={e['header'] for e in bodies[1]['payload_fault']['events'] if e['kind'] in ('repair_received','reconstructed')}
            delivered={r['header'] for r in journal(output/'host-1/fixture/observer-1/output.jsonl') if r['header'] in missing}
            if not missing or not missing<=repaired&delivered:raise ValueError('native omitted payload recovery is incomplete')
            recovery={'headers':sorted(missing),'native_repair_and_materialization':True}
        evidence={'exact_native_prefix_agreement':True,'payload_recovery':recovery,'comparison_eligible':False}
        if cfg.get('threshold_signatures'):
            from run_simpleit_local import summarize_threshold
            evidence.update(threshold_metrics=summarize_threshold(counters,run),threshold_public_sha256=key_hash)
        return evidence
    finally:db.commit();db.close()

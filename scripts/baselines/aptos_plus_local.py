#!/usr/bin/env python3
"""Local smoke test of the actual upstream Jolteon* round manager with Quorum Store proofs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'scripts'))
import build_raptr_shared as build
from baselines.raptr import config_metrics_address, metric_rows
from baselines.raptr_ingress import encode_batch

PATCHES = [ROOT/'benchmarks/patches/raptr-local.patch', ROOT/'benchmarks/patches/raptr-aptos-plus.patch']
MARKER = 'DELUGI_EVAL_APTOS_PLUS activated proof-only Jolteon* with order votes'
DROPPED = 'DELUGI_EVAL_APTOS_PLUS restricted initial QS message to its creator'
METRICS = ('raptr_baseline_ingress_transactions','raikou_mempool_insert_to_commit_latency_count',
           'raikou_mempool_insert_to_commit_latency_sum','quorum_store_proof_size_when_pull_sum',
           'num_inline_batches_in_block_proposal_sum','aptos_consensus_order_vote_broadcasted',
           'aptos_consensus_order_vote_added','aptos_consensus_successful_executed_with_order_vote_qc',
           'quorum_store_num_txns_per_block_sum','raptr_baseline_tcp_written_bytes')


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def compile_node(directory):
    directory.mkdir(parents=True, exist_ok=False)
    source = directory/'source'
    source.mkdir()
    with tempfile.TemporaryFile() as f:
        subprocess.run(['git','-C',build.SOURCE_GIT,'archive',build.PIN], stdout=f, check=True)
        f.seek(0)
        with tarfile.open(fileobj=f) as archive:
            archive.extractall(source, filter='data')
    for patch in PATCHES:
        subprocess.run(['patch','-p1','-i',patch], cwd=source, stdin=subprocess.DEVNULL, check=True)
    utility=source/'aptos-node/src/bin/aptos-plus-genesis.rs'
    utility.parent.mkdir(exist_ok=True)
    shutil.copyfile(Path(__file__).with_name('aptos_plus_genesis.rs'),utility)
    env=build.environment(build.TOOLCHAIN,directory/'target',build.CARGO_HOME,jobs=3)
    env['CONSENSUS_ONLY_PERF_TEST']='1'
    with (directory/'cargo.log').open('w') as log:
        subprocess.run([build.TOOLCHAIN/'cargo','build','--offline','--locked','-p','aptos-node',
                        '--features','consensus-only-perf-test,failpoints,smoke-test'],
                       cwd=source,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
    result={'upstream_pin':build.PIN,'patch_sha256':{p.name:sha(p) for p in PATCHES},
            'binary_sha256':sha(directory/'target/debug/aptos-node'),
            'genesis_tool_sha256':sha(directory/'target/debug/aptos-plus-genesis'),
            'genesis_tool_source_sha256':sha(utility)}
    (directory/'build.json').write_text(json.dumps(result,indent=2)+'\n')


def trial_configs(swarm, directory, n, local_service_base):
    paths=[]; end_points=[]; ports=set()
    for i in range(n):
        template=(swarm/str(i)).resolve(); dest=directory/str(i); dest.mkdir(mode=0o700)
        # Copy only bootstrap data for this local benchmark committee. Its old DB and safety state stay in the archive.
        for name in ('genesis.blob','validator-identity.yaml','vfn-identity.yaml'):
            shutil.copyfile(template/name,dest/name); (dest/name).chmod(0o600)
        s=(template/'node.yaml').read_text().replace(str(template),str(dest)).replace('/ip4/0.0.0.0/','/ip4/127.0.0.1/')
        if s.count('consensus:\n') != 1 or '  quorum_store:' in s:
            raise ValueError('expected the archived Forge consensus template')
        s=s.replace('consensus:\n','consensus:\n  quorum_store:\n    enable_opt_quorum_store: false\n    allow_batches_without_pos_in_proposal: false\n')
        s=s.replace('inspection_service:\n  port:', 'inspection_service:\n  address: "127.0.0.1"\n  port:')
        s=s.replace('admin_service:\n  port:', 'admin_service:\n  enabled: false\n  address: "127.0.0.1"\n  port:')
        # Genesis binds the validator P2P addresses. HTTP and monitoring service ports
        # are local to this run and can otherwise collide with client ephemeral ports.
        service=local_service_base+10*i
        s=re.sub(r'(?m)^(api:\n  address: ")127\.0\.0\.1:\d+"',lambda m:m[1]+f'127.0.0.1:{service}"',s)
        s=re.sub(r'(?m)^(inspection_service:\n  address: "127\.0\.0\.1"\n  port:) \d+',lambda m:m[1]+f' {service+1}',s)
        s=re.sub(r'(?m)^(  backup_service_address: ")127\.0\.0\.1:\d+"',lambda m:m[1]+f'127.0.0.1:{service+2}"',s)
        path=dest/'node.yaml';path.write_text(s);paths.append(path)
        api=re.search(r'(?m)^api:\n  address: "(127\.0\.0\.1:\d+)"',s)
        if not api: raise ValueError('expected a node-local HTTP API')
        end_points.append('http://'+api[1]);ports.update(map(int,re.findall(r'/ip4/127\.0\.0\.1/tcp/(\d+)',s)))
        ports.update(map(int,re.findall(r'127\.0\.0\.1:(\d+)',s)));ports.update(map(int,re.findall(r'(?m)^  port: (\d+)',s)))
    for port in ports:
        with socket.socket() as test:
            test.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            test.bind(('127.0.0.1',port))
    return paths,end_points


def workload(path, n, count, rate):
    # The source is a verified local signed-transaction output journal. Requests are replayed into a fresh epoch.
    origins=[[] for _ in range(n)]; seen=set()
    if path.is_dir():
        files={}
        manifest=json.loads((path/'manifest.json').read_text())
        if manifest['status']!='completed' or not manifest['authentication']['verified']:
            raise ValueError('expected a verified common-node native-input archive')
        verified={row['signer']:row['receipt_sha256'] for row in manifest['authentication']['replicas'] if row['verified']}
        config=json.loads((path/'config.json').read_text())
        same_population=(n==len(config['addresses']) and rate==config['sustained_workload']['total_honest_input_tps'])
        for i in range(n):
            base=path / 'replicas' / f'node-{i}'
            journal=base/'planned.jsonl'
            if sha(base/'final.json')!=verified[i]:
                raise ValueError('planned input receipt differs from the verified signer')
            body=json.loads((base/'final.json').read_text())['body']
            signed=body['files']
            files[str(i)]=sha(journal)
            if next(ent['sha256'] for ent in signed if ent['name']=='planned.jsonl')!=files[str(i)]:
                raise ValueError('planned journal changed after the authenticated run')
            with journal.open() as fh:
                for line in fh:
                    tx=json.loads(line)
                    if tx['request_id'] in seen:raise ValueError('duplicate planned request')
                    seen.add(tx['request_id']);origins[i].append(bytes.fromhex(tx['native_transaction_bcs_hex']))
                    if len(origins[i])==count:break
            if len(origins[i])!=count:raise ValueError('too few planned inputs at an origin')
            if same_population:
                requests=base/'requests.jsonl'
                if sha(requests)!=next(ent['sha256'] for ent in signed if ent['name']=='requests.jsonl'):
                    raise ValueError('native input timing journal drift')
                with requests.open() as stream:
                    rows=[json.loads(line) for line in stream][:count]
                if len(rows)!=count or any(row['planned_us']-body['epoch_us'] != (j*n+i)*1_000_000//rate
                                           for j,row in enumerate(rows)):
                    raise ValueError('native per-request schedule differs')
        return origins,files,same_population
    with path.open() as fh:
        for line in fh:
            for batch in json.loads(line)['batches']:
                for t in batch['transactions']:
                    i=t['origin'];req=t['request_id']
                    if t['eligible'] and req not in seen and 0<=i<n and len(origins[i])<count:
                        seen.add(req);origins[i].append(bytes.fromhex(t['native_transaction_bcs_hex']))
            if all(len(g)==count for g in origins):return origins,{'output_journal':sha(path)},False
    raise ValueError('insufficient unique signed requests')


def get(url, data=None):
    req=urllib.request.Request(url,data=data,headers={'Content-Type':'application/octet-stream'} if data else {})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req,timeout=2) as r:
        return r.read().decode()


def sample(url, path):
    raw=get(url);path.write_text(raw)
    values=dict.fromkeys(METRICS,0)
    for name,_,value in metric_rows(raw):
        if name in values:values[name]+=value
    return values


def sample_nodes(metrics, paths, name):
    def read_one(pair):
        url, path=pair
        values=sample(url,path.parent/f'{name}.prom')
        return time.monotonic_ns(),values
    with ThreadPoolExecutor(max_workers=len(paths)) as pool:
        samples=list(pool.map(read_one,zip(metrics,paths)))
    return [t for t,_ in samples],[m for _,m in samples]


def run(args):
    binary=args.binary.resolve();directory=args.directory.resolve();directory.mkdir(parents=True,exist_ok=False, mode=0o700)
    n=args.nodes
    genesis=args.binary.resolve().with_name('aptos-plus-genesis')
    subprocess.run([genesis,'inspect',args.swarm/'0/genesis.blob'],check=True)
    paths,api=trial_configs(args.swarm,directory,n,args.local_service_base)
    txs,input_hashes,same_schedule=workload(args.workload,n,args.per_origin,args.rate)
    metrics=[config_metrics_address(path) for path in paths]
    if args.scenario=='rotation' and n!=10:
        raise ValueError('rotating two faulty producers requires the ten-node committee')
    nodes=[];logs=[];result={'upstream_pin':build.PIN,'binary_sha256':sha(binary),'mode':args.scenario,
                            'genesis_sha256':sha(args.swarm/'0/genesis.blob'),'genesis_verifier_sha256':sha(genesis),
                            'nodes':n,'input_journal_sha256':input_hashes,'planned_per_origin':args.per_origin,
                            'matches_verified_per_request_schedule':same_schedule,
                            'rate_tx_s':args.rate,'drain_s':args.drain,
                            'delta_config':'native Jolteon* RoundManager timers from effective node configuration',
                            'patch_sha256':{p.name:sha(p) for p in PATCHES}}
    try:
        for i,path in enumerate(paths):
            env=dict(os.environ,DELUGI_EVAL_APTOS_PLUS='1',CONSENSUS_ONLY_PERF_TEST='1',APTOS_DISABLE_TELEMETRY='true',
                     RAYON_NUM_THREADS='2',TOKIO_WORKER_THREADS='2')
            # The pinned Aptos transport consults HTTPS_PROXY even for direct TCP dials.
            for key in ('NO_PROXY','no_proxy'):
                env[key]=','.join(filter(None,(env.get(key,''),'127.0.0.1,localhost,::1')))
            if args.scenario=='withhold' and i==0:env['DELUGI_EVAL_WITHHOLD_FIRST_BATCH']='1'
            if args.scenario=='rotation' and i<2:env['DELUGI_EVAL_APTOS_ROTATING_INDEX']=str(i)
            log=(path.parent/'process.log').open('wb');logs.append(log)
            nodes.append(subprocess.Popen([binary,'-f',path],cwd=path.parent,env=env,stdin=subprocess.DEVNULL,
                                          stdout=log,stderr=subprocess.STDOUT,start_new_session=True))
        deadline=time.monotonic()+100
        while True:
            if any(p.poll() is not None for p in nodes):raise RuntimeError('validator exited during startup')
            if time.monotonic()>deadline:raise TimeoutError('native committee startup')
            if all(MARKER in (p.parent/'process.log').read_text(errors='replace') for p in paths):
                try:
                    for url in api:get(url+'/health_check')
                    break
                except OSError:pass
            time.sleep(.25)
        _,begin=sample_nodes(metrics,paths,'before')
        started=time.monotonic(); wall_started_us=time.time_ns()//1000; origin_acked=[]
        def submit(i):
            issue_ms=[];ack_ms=[]
            for j,tx in enumerate(txs[i]):
                target=started + (j*n+i)/args.rate
                if time.monotonic()<target:time.sleep(target-time.monotonic())
                issue_ms.append((time.monotonic()-target)*1000)
                get(api[i]+'/submit_txn_batch',encode_batch([tx]))
                ack_ms.append((time.monotonic()-target)*1000)
            return issue_ms,ack_ms
        with ThreadPoolExecutor(max_workers=n) as pool:delivery=list(pool.map(submit,range(n)))
        origin_acked=[len(a) for _,a in delivery]
        for k,idx in [('http_issue_lateness_ms',0),('http_ack_lateness_ms',1)]:
            vals=sorted(v for pair in delivery for v in pair[idx]);result[k]={'mean':sum(vals)/len(vals),
                'p95':vals[(len(vals)-1)*95//100],'max':vals[-1]}
        window=started+args.per_origin*n/args.rate
        result['input_start_unix_us']=wall_started_us
        result['input_end_unix_us']=wall_started_us+round((window-started)*1e6)
        result['drain_end_unix_us']=result['input_end_unix_us']+round(args.drain*1e6)
        if time.monotonic()<window:time.sleep(window-time.monotonic())
        sample_times,in_window=sample_nodes(metrics,paths,'window')
        result['window_boundary_sample_offsets_ms']=[(t/1e9-window)*1000 for t in sample_times]
        result['window_tcp_bytes']=[m['raptr_baseline_tcp_written_bytes']-begin[i]['raptr_baseline_tcp_written_bytes']
                                    for i,m in enumerate(in_window)]
        result['window_local_commit_notifications']=[m['raikou_mempool_insert_to_commit_latency_count']-begin[i]['raikou_mempool_insert_to_commit_latency_count']
                                                      for i,m in enumerate(in_window)]
        limit=window+args.drain
        while time.monotonic() < limit:
            if any(p.poll() is not None for p in nodes):raise RuntimeError('validator exited during workload')
            time.sleep(min(.2,max(0,limit-time.monotonic())))
        wall_after_us=time.time_ns()//1000
        result['wall_monotonic_elapsed_discrepancy_us']=(wall_after_us-wall_started_us)-(time.monotonic()-started)*1e6
        _,final=sample_nodes(metrics,paths,'after')
        delta=[{k:v-begin[i][k] for k,v in m.items()} for i,m in enumerate(final)]
        result.update(metrics_per_origin=delta, http_accepted_per_origin=origin_acked,
                      elapsed_s=time.monotonic()-started, local_fault_logs=[(p.parent/'process.log').read_text(errors='replace').count(DROPPED) for p in paths])
        records=[]; ordered=[];window_counts=[];drained_counts=[]
        owners={hashlib.sha3_256(tx).hexdigest():i for i,group in enumerate(txs) for tx in group}
        if len(owners)!=sum(map(len,txs)):raise ValueError('duplicate native transaction')
        window_end=wall_started_us+(window-started)*1e6
        drain_end=wall_started_us+(limit-started)*1e6
        for i,p in enumerate(paths):
            log=(p.parent/'process.log').read_text(errors='replace')
            if 'panicked at' in log:raise ValueError('upstream task panic in native process log')
            sequence=[]; seen=set();own_window=0;own_drain=0
            for ts,ids in re.findall(r'DELUGI_EVAL_APTOS_APPEND (\d+) \d+ \S+ ([0-9a-f,]+)',log):
                timestamp=int(ts)
                if timestamp>drain_end:continue
                if timestamp<wall_started_us:raise ValueError('request appended before input')
                for digest in ids.split(','):
                    if digest not in owners or digest in seen:raise ValueError('duplicate or unrecognized ordered transaction')
                    seen.add(digest);sequence.append(digest)
                    if owners[digest]==i:
                        own_drain+=1;own_window+=int(timestamp<window_end)
            ordered.append(sequence);window_counts.append(own_window);drained_counts.append(own_drain)
            for r,count,digest in re.findall(r'DELUGI_EVAL_APTOS_PLUS rotating batch round=(\d+) recipients=(\d+) digest=(\S+)',log):
                r,count=int(r),int(count)
                if i!=(r-1)%2 or count not in (1,2):raise ValueError('invalid rotating batch')
                records.append({'producer':i,'round':r,'initial_recipients':count,'digest':digest})
        result['restricted_rotating_batches']=records
        longest=max(ordered,key=len)
        if any(seq!=longest[:len(seq)] for seq in ordered):raise ValueError('materialized ordered output prefix differs')
        result.update(verified_native_output_prefixes_agree=True,
                      first_own_append_in_window=window_counts,first_own_append_through_drain=drained_counts,
                      unique_tx_output_per_replica=[len(seq) for seq in ordered])
        if min(map(len,ordered))==0:raise ValueError('missing materialized ordered native transactions')
        if not all(m['raptr_baseline_ingress_transactions']==args.per_origin and m['aptos_consensus_order_vote_added']>0
                   and m['num_inline_batches_in_block_proposal_sum']==0 for m in delta):
            raise ValueError('missing native ingress or order-vote evidence')
        if sum(m['quorum_store_proof_size_when_pull_sum'] for m in delta)<=0:raise ValueError('no certified proposal observed')
        if args.scenario=='withhold' and result['local_fault_logs']!=[1]+[0]*(n-1):raise ValueError('omission hook did not fire exactly once')
        if args.scenario=='rotation' and {rec['producer'] for rec in records}!={0,1}:raise ValueError('both rotating producers must act')
        result['status']='completed'
    except Exception as err:
        result['error']=str(err);result['status']='failed';raise
    finally:
        for p in nodes:
            if p.poll() is None:os.killpg(p.pid,signal.SIGTERM)
        for p in nodes:
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait()
        for log in logs:log.close()
        (directory/'summary.json').write_text(json.dumps(result,indent=2)+'\n')


def summarize(directory, output, input_archive):
    receipt=json.loads((directory/'build.json').read_text())
    cells={}
    for case in ('healthy','rotation'):
        trial=directory/f'matched-singletons-{case}'
        path=trial/'summary.json'
        result=json.loads(path.read_text());n=result['nodes']
        if not (result['status']=='completed' and result['mode']==case and n==10
                and result['binary_sha256']==receipt['binary_sha256']
                and result['patch_sha256']==receipt['patch_sha256'] and result['verified_native_output_prefixes_agree']
                and result['matches_verified_per_request_schedule']):
            raise ValueError('incomplete or differently built trial')
        honest=range(2,n)
        seconds=result['planned_per_origin']*n/result['rate_tx_s']
        txs,hashes,schedule=workload(input_archive,n,result['planned_per_origin'],result['rate_tx_s'])
        assert hashes==result['input_journal_sha256'] and schedule
        owners={hashlib.sha3_256(tx).hexdigest():i for i,group in enumerate(txs) for tx in group}
        # Older live summaries retained cutoff counts without serializing their absolute
        # anchor. The pre-window sample finishes before input, and each window sample
        # file is written after the nominal cutoff, on the same host as the nodes.
        stamp=result.get('input_start_unix_us')
        if stamp is None:
            before=max((trial/str(i)/'before.prom').stat().st_mtime_ns//1000 for i in range(n))
            after=min((trial/str(i)/'window.prom').stat().st_mtime_ns//1000 for i in range(n))-round(seconds*1e6)
            tolerance=1000+abs(round(result['wall_monotonic_elapsed_discrepancy_us']))
            interval=[before-tolerance,after+tolerance]
        else:
            interval=[stamp,stamp]
        assert interval[0]<=interval[1]
        bounded={};sequences=[]
        for i in range(n):
            log=(trial/str(i)/'process.log').read_text(errors='replace')
            output_events=[(int(ts),digest) for ts,group in re.findall(r'DELUGI_EVAL_APTOS_APPEND (\d+) \d+ \S+ ([0-9a-f,]+)',log)
                           for digest in group.split(',')]
            seq=[digest for _,digest in output_events]
            assert set(seq)<=owners.keys() and len(set(seq))==len(seq)
            sequences.append(seq)
            for cutoff,reported,length in [('window',result['first_own_append_in_window'],seconds),
                                           ('drain',result['first_own_append_through_drain'],seconds+result['drain_s'])]:
                thresholds=[anchor+round(length*1e6) for anchor in interval]
                bounds=[sum(ts<boundary and owners[digest]==i for ts,digest in output_events) for boundary in thresholds]
                assert bounds[0]<=reported[i]<=bounds[1]
                if i in honest:
                    existing=bounded.setdefault(cutoff,[0,0]);existing[0]+=bounds[0];existing[1]+=bounds[1]
        longest=max(sequences,key=len)
        assert all(longest[:len(seq)]==seq for seq in sequences)
        window=sum(result['first_own_append_in_window'][i] for i in honest)
        committed=sum(result['first_own_append_through_drain'][i] for i in honest)
        m=result['metrics_per_origin']
        cells[case]={'summary_sha256':sha(path),'genesis_sha256':result['genesis_sha256'],
            'planned_input_sha256_by_origin':result['input_journal_sha256'],'healthy_origins':list(honest),
            'input_s':seconds,'drain_s':result['drain_s'],'rate_tx_s':result['rate_tx_s'],'http_admitted':sum(result['http_accepted_per_origin']),
            'planned_at_healthy_origins':len(honest)*result['planned_per_origin'],'honest_own_first_appends_in_window':window,
            'honest_own_first_appends_through_drain':committed,'honest_in_window_tps':window/seconds,
            'all_origin_first_appends_through_drain':sum(result['first_own_append_through_drain']),
            'ordered_transactions_at_each_replica':result['unique_tx_output_per_replica'],
            'proof_references_in_proposer_pulls':sum(x['quorum_store_proof_size_when_pull_sum'] for x in m),
            'inline_batches_in_proposer_pulls':sum(x['num_inline_batches_in_block_proposal_sum'] for x in m),
            'order_votes_added_at_validators':sum(x['aptos_consensus_order_vote_added'] for x in m),
            'successful_native_order_certificate_callbacks':sum(x['aptos_consensus_successful_executed_with_order_vote_qc'] for x in m),
            'tcp_written_bytes_window':sum(result['window_tcp_bytes']),
            'traffic_boundary_offsets_ms':result['window_boundary_sample_offsets_ms'],
            'wall_monotonic_elapsed_discrepancy_us':result['wall_monotonic_elapsed_discrepancy_us'],
            'offline_honest_count_bounds':bounded,'input_start_unix_us_bounds':interval,
            'exact_input_start_retained':stamp is not None,
            'http_issue_lateness_ms':result['http_issue_lateness_ms'],'http_ack_lateness_ms':result['http_ack_lateness_ms'],
            'restricted_batches':result['restricted_rotating_batches'],
            'hashes_by_replica':{str(i):{name:sha(trial/str(i)/name) for name in
                ('node.yaml','process.log','before.prom','window.prom','after.prom')} for i in range(n)}}
    if any(cells['healthy'][k]!=cells['rotation'][k] for k in
           ('genesis_sha256','planned_input_sha256_by_origin','input_s','drain_s','rate_tx_s')):
        raise ValueError('unmatched native committee, input, or time bounds')
    output.write_text(json.dumps({'build':receipt,'cells':cells},indent=2,sort_keys=True)+'\n')


def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='action',required=True)
    b=sub.add_parser('build');b.add_argument('directory',type=Path)
    s=sub.add_parser('summarize');s.add_argument('directory',type=Path);s.add_argument('--output',type=Path,required=True)
    s.add_argument('--input-archive',type=Path,required=True)
    r=sub.add_parser('run'); r.add_argument('directory',type=Path);r.add_argument('--swarm',type=Path,required=True)
    r.add_argument('--workload',type=Path,required=True);r.add_argument('--binary',type=Path,required=True)
    r.add_argument('--scenario',choices=('healthy','withhold','rotation'),required=True);r.add_argument('--per-origin',type=int,default=50)
    r.add_argument('--nodes',choices=(4,10),type=int,default=4);r.add_argument('--rate',type=int,default=100)
    r.add_argument('--drain',type=float,default=6)
    r.add_argument('--local-service-base',type=int,default=30400)
    args=parser.parse_args()
    if args.action=='build':compile_node(args.directory.resolve())
    elif args.action=='summarize':summarize(args.directory,args.output,args.input_archive)
    elif args.rate<=0 or args.per_origin<=0 or args.drain<0:parser.error('invalid rate, per-origin count or drain')
    else:run(args)


if __name__=='__main__':main()

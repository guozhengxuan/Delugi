#!/usr/bin/env python3
"""Published native Autobahn with independent arrivals and verified output cohorts.

Each validator keeps its native primary and worker processes, cryptography,
RocksDB, batching, repair and leader selection. A separate application process
joins ordered primary headers with verified locally retained worker payloads.
"""
from __future__ import annotations
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import resource
import secrets

sys.path.insert(0,str(Path(__file__).resolve().parent))
import native_artifacts as artifact
import native_faults
import native_receipts
import native_cohort_store
import autobahn_threshold as threshold
sys.path.insert(0,str(artifact.ROOT/"scripts"))
import cohort_metrics
from evaluation_parameters import autobahn_fast_path_timeout
from local_results import new_run_path
import network_delay


def allocate_base(count, reservations=None):
    # The native listeners bind INADDR_ANY. Reserving a block starting
    # at a port assigned by bind(0) puts listeners in the ephemeral range,
    # where outgoing connections from earlier replicas can take their ports.
    if not 1 <= count <= 300:
        raise ValueError("unexpected Autobahn port count")
    for _ in range(100):
        base=12000+secrets.randbelow(30000-12000-count+1)
        held=[]
        try:
            for port in range(base,base+count):
                listener=socket.socket();held.append(listener);listener.bind(("0.0.0.0",port))
            if reservations is not None:
                reservations.extend(held)
                held=[]
            return base
        except OSError:pass
        finally:
            for listener in held:listener.close()
    raise RuntimeError("Cannot reserve contiguous native worker ports")


def prefix_agreement(ledgers,correct):
    sequences=[[ (row["output_index"],row["request_id"],row["exact_batch_id"]) for row in ledgers[i]["outputs"]] for i in correct]
    for sequence in sequences:
        if [x[0] for x in sequence]!=list(range(len(sequence))):raise RuntimeError("Native application output has ordinal gaps")
    common=min(map(len,sequences))
    longest=max(sequences,key=len)
    if any(sequence!=longest[:len(sequence)] for sequence in sequences):raise RuntimeError("Native payload-verified output prefixes disagree")
    import hashlib
    return {"replicas_agree_on_common_prefix":True,"common_prefix_length":common,"sequence_lengths":list(map(len,sequences)),"common_prefix_sha256":hashlib.sha256(json.dumps(sequences[0][:common]).encode()).hexdigest(),"correct_replicas":correct}


def argument_parser():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--local-replay",choices=("uniform","regional"),help="Use the signed four-node local replay preset (100 tx/s, 30 s, 15 s drain, one useful byte)")
    p.add_argument("--replay-egress-mbps",type=int,default=20,help="Shared egress limit per emulated validator")
    p.add_argument("--replay-uniform-delay-ms",type=int,help="One-way delay for uniform replay, default 10 ms")
    p.add_argument("--replay-stress-silent-proxy",action="store_true",help="Keep accepting TCP for the offline validator and retry its absent backend")
    p.add_argument("--build",action="store_true");p.add_argument("--build-only",action="store_true")
    p.add_argument("--disruption-artifact",action="store_true")
    p.add_argument("--threshold-signatures",action="store_true",
                   help="Use compact BLS threshold signatures for availability and consensus certificates")
    p.add_argument("--counterpart-receipt","--source-build-receipt",type=Path,help="Use the in-tree profile build and common node CLI")
    p.add_argument("--silent-first-leader",action="store_true",help="Leave the native slot-1/view-1 leader offline for the run")
    p.add_argument("--warmup",type=float,default=1);p.add_argument("--duration",type=float,default=5)
    p.add_argument("--drain",type=float,default=2);p.add_argument("--deadline-ms",type=float,default=1000)
    p.add_argument("--rate",type=int,default=400);p.add_argument("--useful-bytes",type=int,default=472)
    p.add_argument("--ingress-batch-ms",type=int,default=10);p.add_argument("--batch-bytes",type=int,default=500_000)
    p.add_argument("--fast-path", action=argparse.BooleanOptionalAction, dest="use_fast_path", default=True,
                   help="Allow unanimous Prepare votes to skip Confirm (default enabled). Optimistic lane tips remain enabled.")
    p.add_argument("--fast-path-timeout-ms",type=int,help="Grace after a prepare quorum before taking the slow path (default: max(1, bound_ms // 4))")
    p.add_argument("--view-timeout-ms",type=int,help="Native view-change timer in milliseconds (default: bound_ms). Set to 10 times the one-way delay bound for the paper's Lemma 8 setting.")
    p.add_argument("--bound-ms",type=int,default=100);p.add_argument("--nodes",type=int,default=4)
    p.add_argument('--population-profile',choices=('compact-n10-n50-v1',))
    p.add_argument("--workers",type=int,choices=[1],default=1,help="One native worker per validator in current application adapter")
    p.add_argument("--tokio-workers",type=int,default=2)
    p.add_argument("--bls-workers", type=int, choices=range(9),
                   help="Bound concurrent BLS ingress jobs per primary (default CPUs minus one, clamped to 1..7, 0 inline)")
    p.add_argument("--preconnect", action="store_true",
                   help="Start primary and worker broadcast TCP connections before first use")
    p.add_argument("--faulty-replica",type=int,action="append",default=[])
    p.add_argument("--pause-replica",type=int);p.add_argument("--pause-after",type=float,default=1)
    p.add_argument("--pause-seconds",type=float,default=0.5)
    p.add_argument("--output",type=Path)
    p.add_argument("--cohort-observer",choices=("full","compact"),default="full")
    native_faults.add_arguments(p)
    return p


def view_timeout_ms(args):
    value = args.bound_ms if args.view_timeout_ms is None else args.view_timeout_ms
    if not 0 < value < 2**64:
        raise ValueError("Autobahn view timeout must be a positive u64 millisecond value")
    return value


def main():
    p=argument_parser();args=p.parse_args()
    if args.bls_workers is not None and not args.threshold_signatures:
        p.error("--bls-workers requires --threshold-signatures")
    if args.preconnect and not args.counterpart_receipt:
        p.error("--preconnect requires an in-tree source build receipt")
    if args.threshold_signatures and not args.counterpart_receipt:
        p.error("threshold signatures require a verified in-tree Autobahn build receipt")
    if args.replay_uniform_delay_ms is not None and args.local_replay!='uniform':
        p.error("uniform delay requires --local-replay uniform")
    if args.local_replay:
        p.set_defaults(rate=100,duration=30,drain=15,warmup=0,useful_bytes=1,population_profile='compact-n10-n50-v1',
                       bound_ms=100 if args.local_replay=='uniform' else 1000)
        args=p.parse_args()
        if (not args.counterpart_receipt or args.nodes!=4 or args.pause_replica is not None
                or args.omit_replica is not None or (args.faulty_replica and not args.silent_first_leader)
                or args.cohort_observer!='full' or args.replay_egress_mbps<=0):
            p.error("local replay requires a source build receipt, four validators, full output evidence and a healthy or silent-first-leader case")
        if os.environ.get('DELUGI_SHAPER_CONTROL') or os.environ.get('DELUGI_NETWORK_DELAY_MS'):
            p.error("disable the host shaper when using local replay")
    if args.replay_stress_silent_proxy and not (args.local_replay and args.silent_first_leader):
        p.error("replay-stress-silent-proxy requires local-replay and silent-first-leader")
    if args.silent_first_leader:
        if args.counterpart_receipt is None or args.omit_replica is not None or args.pause_replica is not None:
            p.error("silent-first-leader requires the in-tree receipt and its own fault scenario")
        if args.faulty_replica not in ([],[1]): p.error("silent first leader occupies configured validator 1")
        args.faulty_replica=[1]
    if args.counterpart_receipt and (args.build or args.build_only):
        p.error("build the selected in-tree bundle with scripts/build_autobahn_counterpart.py")
    try:
        native_faults.validate(args,protocol="autobahn")
        fast_path_timeout_ms=autobahn_fast_path_timeout(args.bound_ms,args.fast_path_timeout_ms)
        view_timeout=view_timeout_ms(args)
    except ValueError as error:p.error(str(error))
    compact=args.population_profile=='compact-n10-n50-v1'
    if compact and (not 4 <= args.nodes <= 50 or args.warmup!=0 or not 0<args.duration<=60 or not 0<=args.drain<=15 or args.rate>500_000 or args.useful_bytes>4096):
        p.error('compact native workload envelope exceeded')
    if min(args.duration,args.rate,args.useful_bytes,args.ingress_batch_ms,args.batch_bytes,args.bound_ms,args.tokio_workers,args.deadline_ms)<=0 or min(args.warmup,args.drain)<0 or (not compact and (args.nodes<4 or args.nodes>31 or (args.nodes-1)%3)) or len(set(args.faulty_replica))>(args.nodes-1)//3 or any(i<0 or i>=args.nodes for i in args.faulty_replica):
        p.error("invalid positive settings or Byzantine budget (n4 f1)")
    correct=[i for i in range(args.nodes) if i not in args.faulty_replica]
    if args.pause_replica is not None and not (0<=args.pause_after<args.duration and 0<args.pause_seconds<=args.duration-args.pause_after):p.error("finite disruption must fit measurement window")
    profile="autobahn-blips" if args.disruption_artifact else "autobahn"
    bundle = None
    if args.counterpart_receipt:
        from counterpart_artifacts import UNIFIED_FORMAT, verify_receipt
        bundle,stamp=verify_receipt(args.counterpart_receipt,profile)
        if set(bundle)!={"cli","node","verifier"}: raise ValueError("incomplete Autobahn in-tree bundle")
        source=artifact.ROOT/"core/autobahn/profiles"/("blips" if args.disruption_artifact else "normal")
        pin=artifact.selection("autobahn",args.disruption_artifact)
    else:
        source,pin=artifact.prepare("autobahn",args.disruption_artifact)
    silent={1} if args.silent_first_leader else set()
    running=[index for index in range(args.nodes) if index not in silent]
    target=artifact.ROOT/"benchmark/.cache"/("autobahn-blips-target" if args.disruption_artifact else "autobahn-target")
    output=(args.output or new_run_path("autobahn-native")).resolve();output.mkdir(parents=True,exist_ok=False)
    manifest={"schema":2,"baseline":"autobahn","source_commit":pin["commit"],"source_remote":pin["repository"],"status":"running","commands":[],"settings":vars(args)|{"counterpart_receipt":str(args.counterpart_receipt) if bundle else None,"output":str(output),"replicas":args.nodes,"correct_replicas":correct},"started_unix_ns":time.time_ns(),"limitations":["Native RocksDB non-sync writes; output is verified local payload availability, not durable fsync or VM execution.","Application observer verifies native retained batches and adds local read/journal/poll cost; observer overhead included, not yet independently quantified.","Native slot cuts are linearized by (height, author, full digest), implementing the paper-required deterministic within-slot order absent from the original unused HashMap-ordered upcall.","All native primary/worker traffic included; payload/evidence/repair and crypto CPU decomposition remains separate instrumentation work."]}
    manifest.update(use_fast_path=args.use_fast_path,signature_mode=threshold.mode(args.threshold_signatures),threshold_public_sha256=None,
                    native_qc_binds_lane_tip_map=False)
    if bundle and args.cohort_observer == "full":
        manifest["stage_run_id"] = secrets.token_hex(16)
    runner_files=[Path(__file__),Path(threshold.__file__),Path(native_faults.__file__),Path(cohort_metrics.__file__),Path(native_receipts.__file__),
                  Path(__file__).with_name("autobahn_cohort.py"),Path(native_cohort_store.__file__),artifact.ROOT/"scripts/cohort_store.py",
                  artifact.ROOT/"scripts/evaluation_parameters.py",Path(network_delay.__file__),artifact.ROOT/"scripts/timing_calibration.py",
                  artifact.ROOT/"scripts/stage_summary.py",artifact.ROOT/"scripts/role_summary.py"]
    if args.local_replay:
        import autobahn_replay, run_tcp_delay
        runner_files.extend([Path(autobahn_replay.__file__),Path(run_tcp_delay.__file__),source/'benchmark/benchmark/config.py',
                             artifact.ROOT/'scripts/counterpart_artifacts.py',artifact.ROOT/'scripts/compact_campaign.py'])
    manifest["runner_dependencies"]=native_faults.dependency_hashes(runner_files)
    replay=None;reservations=[];private=None;key_hash=None
    processes=[];streams=[];native_by_replica={i:[] for i in range(args.nodes)};shaped=False;usage_before=None
    try:
        if bundle is not None:
            unified = stamp.get("format") == UNIFIED_FORMAT
            manifest.update(baseline=profile,implementation="in-tree native artifact",build_receipt_sha256=artifact.sha256(args.counterpart_receipt),
                            source_build_profile=stamp["format"], cargo_lock_path="core/build/Cargo.lock" if unified else str((source/"Cargo.lock").relative_to(artifact.ROOT)),
                            cargo_lock_sha256=stamp["lock_sha256"] if unified else artifact.sha256(source/"Cargo.lock"),
                            executable_sha256={key:artifact.sha256(path) for key,path in bundle.items()})
        else:
            if args.build or args.build_only:artifact.build("autobahn",disruption=args.disruption_artifact,output=output/"build",toolchain="stable")
            stamp=json.loads((target/"build-provenance.json").read_text())
            if stamp["source_commit"]!=pin["commit"]:raise RuntimeError("Native build/source pin mismatch")
            diff=subprocess.check_output(["git","-C",str(source),"diff","HEAD"])
            import hashlib
            if hashlib.sha256(diff).hexdigest()!=stamp["source_diff_sha256"]:raise RuntimeError("Native source changed since binary build")
            for entry in stamp["binaries"]:
                if artifact.sha256(entry["path"])!=entry["sha256"]:raise RuntimeError("Native binary hash mismatch")
            manifest.update(build_provenance=stamp,source_diff_sha256=stamp["source_diff_sha256"],cargo_lock_sha256=stamp["cargo_lock_sha256"])
            (output/"source.patch").write_bytes(diff)
            if args.build_only:manifest["status"]="built";return 0
        spec=importlib.util.spec_from_file_location("native_autobahn_config",source/"benchmark/benchmark/config.py")
        config=importlib.util.module_from_spec(spec);spec.loader.exec_module(config)
        binary=bundle["node"] if bundle else target/"release/node"
        keys=[]
        if bundle:
            keys_dir=output/"keys"
            if args.threshold_signatures:
                private=tempfile.TemporaryDirectory(prefix="autobahn-private-")
                keys_dir=Path(private.name)/"keys"
            command=[str(bundle["cli"]),"--protocol",profile,"--keygen",str(keys_dir),"--nodes",str(args.nodes)]
            subprocess.run(command,check=True,capture_output=True,env=threshold.clean_environment())
            if private:
                (output/"keys").symlink_to(keys_dir,target_is_directory=True)
            manifest["commands"].append({"argv":command,"role":"native-keygen"})
            keys=[config.Key.from_file(str(keys_dir/f"key-{i}.json")) for i in range(args.nodes)]
            # Native SemiParallelRRLeaderElector uses the BTreeMap rank (slot+view)%n.
            first=sorted(range(args.nodes),key=lambda i:base64.b64decode(keys[i].name,validate=True))[2]
            if first!=1:
                replacement=keys_dir/"key-swap.tmp"
                (keys_dir/f"key-{first}.json").rename(replacement)
                (keys_dir/"key-1.json").rename(keys_dir/f"key-{first}.json")
                replacement.rename(keys_dir/"key-1.json")
                keys[1],keys[first]=keys[first],keys[1]
            manifest["first_leader"]={"id":1,"author":keys[1].name,"slot":1,"view":1,
                                      "native_rank":2,"offline":1 in silent}
        else:
            for index in range(args.nodes):
                path=output/f"key-{index}.json"
                subprocess.run([str(binary),"generate_keys","--filename",str(path)],check=True,capture_output=True,env=threshold.clean_environment())
                path.chmod(0o600);keys.append(config.Key.from_file(str(path)))
        base_port=allocate_base(6*args.nodes,reservations);committee=config.LocalCommittee([key.name for key in keys],base_port,1)
        committee.print(str(output/"committee.json"))
        if args.threshold_signatures:
            private_dir=Path(private.name)/"shares"
            key_hash=threshold.generate(binary,output/"committee.json",private_dir)
            manifest["threshold_public_sha256"]=key_hash
        parameters={"timeout_delay":view_timeout,"header_size":32,"max_header_delay":args.ingress_batch_ms,"gc_depth":50,"sync_retry_delay":args.bound_ms,"sync_retry_nodes":3,"batch_size":args.batch_bytes,"max_batch_delay":args.ingress_batch_ms,"use_optimistic_tips":True,"use_parallel_proposals":True,"k":4,"use_fast_path":args.use_fast_path,"fast_path_timeout":fast_path_timeout_ms,"use_ride_share":False,"car_timeout":args.bound_ms,"simulate_asynchrony":False,"asynchrony_start":15000,"asynchrony_duration":3000}
        if args.disruption_artifact:
            parameters.update(asynchrony_type=[],asynchrony_start=[],asynchrony_duration=[],affected_nodes=[],egress_penalty=0,use_fast_sync=False,use_exponential_timeouts=False)
        config.NodeParameters(parameters).print(str(output/"parameters.json"))
        if bundle:
            common={"schema":"autobahn-roles-v1","profile":profile,"directory":str(output),"nodes":args.nodes,"correct":correct,
                    "committee_sha256":artifact.sha256(output/"committee.json")}
            for role in ("primary","worker"):
                (output/f"{role}-config.json").write_text(json.dumps(dict(common,role=role),indent=2)+"\n")
            (output/"typed-archive.json").write_text(json.dumps({"schema":"autobahn-native-output-v1","profile":profile,
                   "correct":correct,"committee_sha256":common["committee_sha256"]},indent=2)+"\n")
            manifest["effective_parameters"]={"signature_mode":manifest["signature_mode"],
                "preconnect":args.preconnect, "bls_workers_requested":args.bls_workers,
                "aggregate_offered_tx_s":args.rate,"useful_transaction_bytes":args.useful_bytes,
                "encoded_transaction_bytes":args.useful_bytes+40,"batch_size_bytes":args.batch_bytes,
                "max_batch_delay_ms":args.ingress_batch_ms,"header_size_bytes":parameters["header_size"],
                "max_header_delay_ms":parameters["max_header_delay"],"consensus_timeout_ms":parameters["timeout_delay"],
                "use_fast_path":parameters["use_fast_path"],"use_optimistic_tips":parameters["use_optimistic_tips"],
                "fast_path_timeout_ms":parameters["fast_path_timeout"],"car_timeout_ms":parameters["car_timeout"],
                "sync_retry_delay_ms":parameters["sync_retry_delay"],"max_open_parallel_slots":parameters["k"],
                "max_payloads_per_proposal":None,"max_payloads_support":"native cut refers to lane tips; no matching count cap",
                "fault_budget":(args.nodes-1)//3,"declared_faulty_ids":args.faulty_replica,"offline_validators":sorted(silent),
                "requested_added_one_way_delay_ms":int(os.environ.get("DELUGI_NETWORK_DELAY_MS","0")),
                "configured_added_one_way_delay_ms":0,"delay_scope":"host shaper configuration; actual one-way transit is unmeasured; bound_ms is a protocol timer"}
        if args.local_replay:
            uniform_ms=10 if args.replay_uniform_delay_ms is None else args.replay_uniform_delay_ms
            replay=autobahn_replay.Replay(output,[k.name for k in keys],args.local_replay,silent,
                                          args.replay_stress_silent_proxy,args.replay_egress_mbps,uniform_ms).start()
            manifest['local_replay']=replay.write_roles(correct,profile)
            scalar=uniform_ms if args.local_replay=='uniform' else None
            manifest['effective_parameters'].update(requested_added_one_way_delay_ms=scalar,
                configured_added_one_way_delay_ms=scalar, delay_scope="directed local TCP proxy; matrix and routes in local_replay")
        # Explicit common host CLOCK_MONOTONIC epoch. Remote collectors must use
        # the shared deployment adapter's origin-local clock contract instead.
        epoch=time.clock_gettime_ns(time.CLOCK_MONOTONIC)+2_000_000_000
        manifest["omission_schedule"]=native_faults.arm(args,output,epoch)
        # Native worker client and peer addresses differ; map the latter for selective publication.
        worker_peers={i:committee.json["authorities"][key.name]["workers"][0]["worker_to_worker"] for i,key in enumerate(keys)}
        env=threshold.clean_environment();env.update(TOKIO_WORKER_THREADS=str(args.tokio_workers),RUST_LOG="info",BENCHMARK_EPOCH_NS=str(epoch),BENCHMARK_WARMUP_US=str(int(args.warmup*1e6)),BENCHMARK_DURATION_US=str(int(args.duration*1e6)))
        env["BENCHMARK_DRAIN_US"]=str(int(args.drain*1e6))
        env["DELUGI_AUTOBAHN_PRECONNECT"]="1" if args.preconnect else "0"
        def launch(command,name,environment):
            stream=(output/(name+".log")).open("wb");streams.append(stream)
            manifest["commands"].append({"argv":command,"log":name+".log"})
            process=subprocess.Popen(command,cwd=output,env=environment,stdout=stream,stderr=subprocess.STDOUT,start_new_session=True);processes.append(process);return process
        usage_before=resource.getrusage(resource.RUSAGE_CHILDREN)
        for index in running:
            # Release only this replica's block. The silent leader never listens.
            for reservation in reservations[6*index:6*index+6]:reservation.close()
            base=[str(binary),"-vv","run","--keys",str(output/f"key-{index}.json"),"--committee",str(output/"committee.json"),"--parameters",str(output/"parameters.json")]
            for role,tail in (("primary",["primary"]),("worker-0",["worker","--id","0"])):
                local=env|{"BENCHMARK_OBSERVER_DIR":str(output/f"observer-{index}"/role)}
                local.update(native_faults.environment(args,output,index,worker_peers,role=role))
                if role=="primary":
                    local={key:value for key,value in local.items() if not key.startswith("BENCHMARK_FAULT_")}
                    if args.threshold_signatures:
                        local.update(threshold.primary_environment(output,private_dir,keys[index].name,output/f"observer-{index}"))
                        if args.bls_workers is not None:
                            local[threshold.PREFIX + "WORKERS"] = str(args.bls_workers)
                command=base+["--store",str(output/f"store-{index}-{role}"),*tail]
                if bundle:
                    role_config="primary-config.json" if role=="primary" else "worker-config.json"
                    if replay:role_config=f"replay-{index}/{role_config}"
                    command=[str(bundle["cli"]),"--protocol",profile,"--config",str(output/role_config),"--id",str(index)]
                native_by_replica[index].append(launch(command,f"{role}-{index}",local))
        shaping=network_delay.configure_from_environment("autobahn",list(range(base_port,base_port+6*args.nodes)))
        if shaping is not None:
            shaped=True;manifest["network_shaping"]=shaping
            if bundle:manifest["effective_parameters"]["configured_added_one_way_delay_ms"]=int(os.environ["DELUGI_NETWORK_DELAY_MS"])
        applications=[]
        rates=[0 if index not in correct else args.rate//len(correct)+(correct.index(index)<args.rate%len(correct)) for index in range(args.nodes)]
        if args.omit_replica is not None:rates[args.omit_replica]=args.attacker_rate
        planned_counts=[(int(args.warmup*1e6)+int(args.duration*1e6))*rate//1_000_000 for rate in rates]
        if compact:
            from compact_campaign import origin_plan
            planned_counts=origin_plan(args.rate,round(args.duration*1e6),args.nodes,correct)['counts']
            if args.omit_replica is not None:planned_counts[args.omit_replica]=round(args.duration*1e6)*args.attacker_rate//1000000
        for index,addresses in enumerate(committee.workers_addresses()):
            rate=rates[index]
            command=[sys.executable,str(Path(__file__).with_name("autobahn_cohort.py")),"--origin",str(index),"--rate",str(rate),"--useful-bytes",str(args.useful_bytes),"--epoch-ns",str(epoch),"--warmup-us",str(int(args.warmup*1e6)),"--duration-us",str(int(args.duration*1e6)),"--drain-us",str(int(args.drain*1e6)),"--workers","1","--address",addresses[0][1],"--observer-dir",str(output/f"observer-{index}"),"--output",str(output/f"ledger-{index}.json")]
            command += ["--cohort-observer",args.cohort_observer,"--planned-counts",",".join(map(str,planned_counts))]
            if "stage_run_id" in manifest:
                command += ["--stage-protocol", profile, "--stage-run-id", manifest["stage_run_id"]]
            if compact:command+=['--global-rate',str(args.rate),'--honest-origins',','.join(map(str,correct))]
            applications.append(launch(command,f"application-{index}",env))
        manifest["process_ids"]=[process.pid for process in processes];paused=False;resumed=False
        cpu_before=None;cpu_after=None
        end=epoch+int((args.warmup+args.duration+args.drain)*1e9)
        while time.clock_gettime_ns(time.CLOCK_MONOTONIC)<end or any(process.poll() is None for process in applications):
            now=(time.clock_gettime_ns(time.CLOCK_MONOTONIC)-epoch)/1e9
            if (compact and profile == "autobahn" and args.drain == 5 and len(correct) == args.nodes
                    and not args.faulty_replica and args.pause_replica is None and now >= args.warmup+args.duration
                    and not manifest.get("drain_release")):
                import adaptive_drain
                if adaptive_drain.poll([output/f"observer-{i}" for i in correct]):
                    manifest["drain_release"] = True
                    end = min(end, time.clock_gettime_ns(time.CLOCK_MONOTONIC))
            if cpu_before is None and now>=args.warmup:cpu_before=native_faults.cpu_snapshot(output)
            if cpu_after is None and now>=args.warmup+args.duration:cpu_after=native_faults.cpu_snapshot(output)
            if args.pause_replica is not None:
                if not paused and now>=args.warmup+args.pause_after:
                    for process in native_by_replica[args.pause_replica]:os.kill(process.pid,signal.SIGSTOP)
                    if bundle:
                        for process in native_by_replica[args.pause_replica]:
                            stopped_pid,status=os.waitpid(process.pid,os.WUNTRACED)
                            if stopped_pid!=process.pid or not os.WIFSTOPPED(status):
                                raise RuntimeError("native process did not enter the requested pause")
                        manifest["pause_signals"]={"paused_us":(time.clock_gettime_ns(time.CLOCK_MONOTONIC)-epoch)//1000,
                                                  "pids":[child.pid for child in native_by_replica[args.pause_replica]]}
                    paused=True
                if paused and not resumed and now>=args.warmup+args.pause_after+args.pause_seconds:
                    for process in native_by_replica[args.pause_replica]:os.kill(process.pid,signal.SIGCONT)
                    if bundle:manifest["pause_signals"]["resumed_us"]=(time.clock_gettime_ns(time.CLOCK_MONOTONIC)-epoch)//1000
                    resumed=True
            if any(process.poll() is not None for row in native_by_replica.values() for process in row):raise RuntimeError("Native primary/worker exited prematurely")
            if any(process.poll() not in (None,0) for process in applications):raise RuntimeError("Native application observer failed; inspect log")
            if time.clock_gettime_ns(time.CLOCK_MONOTONIC)>end+5_000_000_000:raise RuntimeError("Application observation missed bounded shutdown")
            time.sleep(0.01)
        time.sleep(0.03)  # allow aggregate IO snapshot after measurement boundary
        manifest["omission_observation"]=native_faults.collect_omissions(output)
        if args.crypto_meter=="on":manifest["crypto_cpu_ledger"]=native_faults.cpu_ledger(cpu_before or {},cpu_after or {},native_faults.cpu_snapshot(output))
        manifest["observer_control"]={"mode":args.cohort_observer,"scope":"Detailed cohort observer; identical native slot zipper, retained-payload digest/content validation and contiguous materialization in both modes; native payload-copy and slot-journal cost retained in both.","per_request_timestamps_and_rows":args.cohort_observer=="full","latency_available":args.cohort_observer=="full"}
        if args.cohort_observer=="compact":
            # Compact observer controls preserve the historical bitmap/checkpoint
            # format. Full-cohort campaign reduction below never loads these
            # complete files or populations into controller memory.
            ledgers={i:json.loads((output/f"ledger-{i}.json").read_text()) for i in range(args.nodes)}
            receipts={index:ledger["compact_receipt"] for index,ledger in ledgers.items()}
            manifest["compact_output_agreement"]=native_receipts.compare(receipts,correct)
            manifest["finite_output_receipt"]=native_receipts.summarize(receipts,{i:ledgers[i]["admitted_bits"] for i in correct},correct)
            manifest["agreement"]=manifest["compact_output_agreement"]
            io=[json.loads((output/f"observer-{i}"/role/"io.json").read_text()) for i in running for role in ("primary","worker-0")]
            manifest["traffic_ledger"]={"per_process":io,"measurement_written_bytes":sum(row["window_written_bytes"] for row in io),"whole_run_written_bytes":sum(row["written_bytes"] for row in io),"counter_boundary":"successful_replica_tcp_stream_writes"}
            manifest["status"]="completed"
        else:
            staging=native_cohort_store.NativeStore(output/"native-cohort-stage.sqlite",population_profile=args.population_profile)
            try:
                for i in range(args.nodes):staging.legacy(output/f"ledger-{i}.json",i)
                archive=staging.archive(output/"cohorts")
            finally:staging.close()
            reduced=native_cohort_store.reduce_archive(archive,output/"cohort-reduction.sqlite",correct,args.deadline_ms)
            manifest.update({key:reduced[key] for key in ("cohort","agreement","cohort_archive","output_exclusions","finite_output_receipt")})
            manifest["compact_output_agreement"]={**reduced["agreement"],"receipt_check":"native final rolling receipt fingerprint checked against streamed exact output; checkpoint/bitmap diagnostics retained in raw ledgers"}
            io=[json.loads((output/f"observer-{i}"/role/"io.json").read_text()) for i in running for role in ("primary","worker-0")]
            written=sum(row["window_written_bytes"] for row in io);total=sum(row["written_bytes"] for row in io)
            manifest["traffic_ledger"]={"per_process":io,"measurement_written_bytes":written,"whole_run_written_bytes":total,"counter_boundary":"successful_replica_tcp_stream_writes","includes":"native primary and worker sockets including intra-validator traffic; external client sends excluded"}
            window=manifest["cohort"]["window"]
            manifest["comparison"]={"protocol":profile if bundle else "autobahn","replicas":args.nodes,"offered_tx_s":args.rate,"bound_ms":args.bound_ms,"transaction_bytes":args.useful_bytes+40,"useful_transaction_bytes":args.useful_bytes,"ingress_batch_ms":args.ingress_batch_ms,"warmup_seconds":args.warmup,"measurement_seconds":args.duration,"accounting_schema":1,"endpoint_contract":cohort_metrics.ENDPOINT,"latency_endpoint":"Independent origin application ingress to payload-verified contiguous native header/worker-batch output using one local monotonic clock; includes observer polling and local read cost.","cohort":manifest["cohort"],"unique_completion_tps":window["unique_completion_tps"],"completion_count":window["completion_count"],"mean_latency_ms":reduced["mean_latency_ms"],"mean_latency_scope":"completed cohort members only; censored cohort quantiles authoritative","generated_count":manifest["cohort"]["scheduled"],"generation_tps":manifest["cohort"]["scheduled"]/args.duration,"traffic_boundary":"successful_replica_tcp_stream_writes","replica_tcp_written_bytes":written,"replica_tcp_read_bytes":sum(row["window_read_bytes"] for row in io),"replica_tcp_written_bytes_per_second":written/args.duration,"end_pending_generated_transactions_at_origins":[row["pending"] for row in manifest["cohort"]["origins"]],"resource_cost":cohort_metrics.cost_ratios(written,manifest["cohort"])}
            manifest["comparison"]["finite_run_resource_cost"]=cohort_metrics.cost_ratios(total,manifest["cohort"],boundary="finite_run")
            manifest["comparison"].update(generated_count=window["admission_count"],generation_tps=window["admission_tps"])
            manifest["native_fault_scope"]="Faulty worker initial payload broadcasts and optional payload repair replies; primary consensus/control and honest custody unchanged. Extra faulty-origin traffic is excluded from honest useful-work credit."
            manifest["checks"]={"independent_primary_and_worker_processes":True,"native_crypto_storage_batching_preserved":True,"formal_materialization_endpoint":True,"finite_arrivals_and_unfinished_cohorts":True}
            manifest["status"]="completed"
    except BaseException as error:
        import traceback
        manifest["status"]="failed";manifest["error"]=f"{type(error).__name__}: {error}";(output/"error.txt").write_text(traceback.format_exc())
    finally:
        for row in native_by_replica.values():
            for process in row:
                if process.poll() is None:os.kill(process.pid,signal.SIGCONT)
        for process in processes:
            if process.poll() is None:process.terminate()
        for process in processes:
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait()
        for stream in streams:stream.close()
        if manifest.get("status")=="completed":
            try:
                threshold.check_validator_logs(p for p in output.glob("*.log")
                                               if p.name.startswith(("primary-", "worker-")))
            except (OSError, RuntimeError) as error:
                manifest.update(status="failed", error=str(error))
        try:
            if replay:
                replay.close()
                (output/'proxy.json').write_text(json.dumps(replay.report())+'\n')
        except Exception as error:
            manifest['replay_cleanup_error']=f'{type(error).__name__}: {error}'
        finally:
            for reservation in reservations:reservation.close()

        if usage_before is not None:
            usage_after=resource.getrusage(resource.RUSAGE_CHILDREN)
            manifest["process_cpu"]={"scope":"Whole finite run through process shutdown; all native primary/worker and application child processes, excludes runner and prior build/genesis", "user_seconds":usage_after.ru_utime-usage_before.ru_utime,"system_seconds":usage_after.ru_stime-usage_before.ru_stime}
        if bundle and manifest.get("status")=="completed":
            verify=[str(bundle["cli"]),"--protocol",profile,"--config",str(output/"primary-config.json"),
                    "--verify-workload-archive",str(output/"typed-archive.json")]
            manifest["commands"].append({"argv":verify,"role":"offline-native-archive-verification"})
            try:
                verify_env=threshold.verifier_environment(output,args.threshold_signatures)
                checked=subprocess.run(verify,capture_output=True,text=True,check=True,env=verify_env)
                manifest["native_output_evidence"]=json.loads(checked.stdout)
                (output/"verified-native-output.json").write_text(checked.stdout)
                proof=manifest["native_output_evidence"]
                threshold.check_proof(proof,key_hash)
                verified=proof["replicas"]
                manifest["qc_signer_identities_available"]=proof.get("qc_signer_identities_available",True)
                if proof.get("profile")!=profile or [row["id"] for row in verified]!=correct:
                    raise ValueError("native archive profile or replica identities differ")
                if args.threshold_signatures:
                    counters={i:threshold.metrics(output/f"observer-{i}",keys[i].name,key_hash) for i in running}
                    manifest["threshold_metrics"]=threshold.summarize(counters,verified,key_hash)
                    manifest["native_qc_binds_lane_tip_map"]=True
                threshold.check_fast_path(verified,args.use_fast_path,manifest.get("threshold_metrics",{}).get("phases"))
                if "stage_run_id" in manifest:
                    from stage_summary import merge
                    reports = [row["origin_stages"] for row in verified]
                    merge(reports, profile, manifest["stage_run_id"], correct, expected=manifest["cohort"])
                    manifest["origin_stages"] = reports
                manifest["finite_delivery_observation"]={"all_correct_delivered_transactions":all(row["transactions"]>0 for row in verified),
                    "all_correct_verified_slots":all(row["complete_slots"]>0 for row in verified),
                    "transaction_prefix_lengths":[row["transactions"] for row in verified]}
                if args.pause_replica is not None and args.cohort_observer=="full":
                    import autobahn_fault_evidence
                    joined=autobahn_fault_evidence.summarize(output,bundle["verifier"],profile,correct,args.pause_replica,manifest["pause_signals"],
                                                            env=verify_env,compact_qc=args.threshold_signatures)
                    manifest["fault_recovery_evidence"]=joined
                    manifest["fault_recovery_checker_sha256"]=artifact.sha256(autobahn_fault_evidence.__file__)
                    (output/"fault-recovery.json").write_text(json.dumps(joined,indent=2)+"\n")
            except (subprocess.SubprocessError, ValueError, OSError, TypeError, KeyError) as error:
                manifest["status"]="failed"
                manifest["error"]="Offline Autobahn typed proof verification failed: "+(getattr(error,"stderr",None) or str(error))
        if private:
            if replay:
                for index in range(args.nodes):
                    link=output/f"replay-{index}/keys/key-{index}.json"
                    if link.is_symlink():link.unlink()
            if (output/"keys").is_symlink():(output/"keys").unlink()
            private.cleanup()
        if shaped:manifest["network_shaping_cleanup"]=network_delay.clear_from_environment()
        if 'replay_cleanup_error' in manifest:
            manifest["status"]="failed"
            manifest.setdefault("error","Autobahn replay cleanup failed: "+manifest['replay_cleanup_error'])
        if args.local_replay and native_faults.dependency_hashes(runner_files)!=manifest["runner_dependencies"]:
            manifest["status"]="failed";manifest["error"]="Autobahn replay sources changed during the run"
        manifest["runner_sha256"]=manifest["runner_dependencies"][str(Path(__file__))];manifest["finished_unix_ns"]=time.time_ns()
        (output/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n");print(output)
    return 0 if manifest["status"] in ("completed","built") else 1

if __name__=="__main__":sys.exit(main())

#!/usr/bin/env python3
"""Exercise the healthy replica-local Mysticeti-C evidence path over loopback.

Use an external directory for disposable validator keys, WALs and journals.
This is a correctness check on a shared host, with no WAN traffic shaping.
"""
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor
from pathlib import Path
import argparse
import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time

import adaptive_drain
import campaign_traffic
import counterpart_artifacts
import experiment_retention
import remote_native
import replica_evidence

native = remote_native.native
proofs = remote_native.proofs


def verify_one(request):
    root = Path(request['root'])
    i = request['host']['replica']
    proof = proofs.verify_mysticeti(root, i, request['settings'])
    state = dict(status='completed', replica=i, native_output=proof)
    report = replica_evidence.native_report(root, request, state)
    return state, report


def wait_up(processes, ports):
    deadline = time.monotonic()+60
    for port in ports:
        while True:
            if time.monotonic() >= deadline or any(p.poll() is not None for p in processes):
                raise RuntimeError('native validator unavailable during startup')
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.2):
                    break
            except OSError:
                time.sleep(.05)


def stop(processes):
    for p in processes:
        if p.poll() is None:
            p.terminate()
    for p in processes:
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def traffic_sample(ports):
    """Retain counter scrape boundaries without copying the whole metrics endpoint."""
    return [dict(request_ns=s['request_started_monotonic_ns'],
                 response_ns=s['response_received_monotonic_ns'],
                 written_bytes=campaign_traffic.count(s['values']['benchmark_tcp_written_bytes']))
            for s in native.mysticeti.snapshots(ports)]


def traffic_summary(samples):
    columns = [samples[k] for k in ('before_load', 'before_measure', 'after_measure', 'final')]
    if not columns[0] or len({len(c) for c in columns}) != 1:
        raise ValueError('incomplete traffic sample')
    for host in zip(*columns):
        for a,b in zip(host,host[1:]):
            if a['written_bytes'] > b['written_bytes'] or a['request_ns'] > b['request_ns']:
                raise ValueError('native counter or clock regressed')
    before, start, end, final = (sum(row['written_bytes'] for row in column) for column in columns)
    return dict(boundary='successful TCP stream writes across local validators, sampled at host-local boundaries',
                load_including_warmup_bytes=end-before, measurement_written_bytes=end-start,
                through_final_sample_bytes=final, samples=samples)


def run(args):
    if not 1 <= args.jobs <= 8 or not 4 <= args.nodes <= 50 or args.duration < 1 or args.warmup < 0:
        raise ValueError('invalid local test parameters')
    binaries, _ = counterpart_artifacts.verify_receipt(args.source_build_receipt, 'mysticeti-c')
    bins = dict(mysticeti=str(binaries['node']), replay=str(binaries['replay']))
    settings = dict(population_profile='compact-n10-n50-v1', rate=args.rate,
                    useful_bytes=args.useful_bytes, warmup=0, duration=args.warmup+args.duration,
                    drain=5, batch_ms=5, bound_ms=args.delta_ms)
    if args.warmup:
        settings['discard_prefix_s'] = args.warmup
    cfg = native.settings(settings, args.nodes, 'mysticeti')
    out = args.output.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    origins = cfg['correct']
    nonce = secrets.token_hex(16)
    directories = [out/str(i) for i in origins]
    files = native.generate('mysticeti', out, ['127.0.0.1']*args.nodes, bins, cfg, nonce)
    ports = native.mysticeti.allocate_ports(args.nodes*2)
    public = out/'fixture/genesis/public-config.yaml'
    content = public.read_text()
    for k, port in enumerate(ports):
        marker = f'127.0.0.1:{1500+k}\n'
        if content.count(marker) != 1:
            raise ValueError('unexpected loopback genesis')
        content = content.replace(marker, f'127.0.0.1:{port}\n')
    public.write_text(content)
    digest = hashlib.sha256((out/'fixture/genesis/committee.yaml').read_bytes()).hexdigest()
    ceremony = {str(i):dict(committee_sha256=digest) for i in origins}
    requests = []
    processes = []
    plan = replica_evidence.fingerprint(dict(settings=cfg, nonce=nonce))
    observers = [root/'observer' for root in directories]
    try:
        for i, root in enumerate(directories):
            for f in files[i]:
                dest = root/f.relative_to(out)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f,dest)
            # The real fleet has an identical absolute work path per host.
            # Isolate those paths when the validators share one filesystem.
            genesis = root/'fixture/genesis'
            key = genesis/f'private-config-{i}.yaml'
            source = str(out/'fixture/genesis'/f'storage-{i}')
            storage = genesis/f'storage-{i}'
            storage.mkdir(mode=0o700)
            private = key.read_text()
            if private.count(source) != 1:
                raise ValueError('unexpected validator storage path')
            key.write_text(private.replace(source, str(storage)))
            requests.append(dict(root=str(root), protocol='mysticeti', settings=cfg,
                                 host=dict(replica=i), nonce=nonce, plan_sha256=plan))
            ((role, argv, env),) = native.launches('mysticeti',root,i,bins,cfg,sys.executable,0)
            with (root/'validator.log').open('xb') as log:
                processes.append(subprocess.Popen(argv, cwd=root, env=native.child_environment('mysticeti',env),
                                                  stdout=log, stderr=subprocess.STDOUT))
        metrics_ports = ports[args.nodes:]
        wait_up(processes, metrics_ports)
        time.sleep(1)
        traffic = dict(before_load=traffic_sample(metrics_ports))
        if not args.warmup:
            traffic['before_measure'] = traffic['before_load']
        for root in directories:
            (root/'arrivals.start').touch(exist_ok=False)
        with ThreadPoolExecutor(max_workers=args.nodes) as pool:
            starts = list(pool.map(lambda root: proofs.wait_mysticeti_start(root, processes), directories))
            # The last observed start is a safe upper bound on all local epochs.
            # The verifier separately censors each ledger at its own native cutoff.
            epoch = max(starts)/1e9
            load_end = epoch+cfg['duration']
            end = load_end+cfg['drain']
            early = False
            while time.clock_gettime(time.CLOCK_MONOTONIC) < end:
                if any(p.poll() is not None for p in processes):
                    raise RuntimeError('native validator exited before receipt freeze')
                now = time.clock_gettime(time.CLOCK_MONOTONIC)
                if 'before_measure' not in traffic and now >= epoch+args.warmup:
                    traffic['before_measure'] = traffic_sample(metrics_ports)
                if 'after_measure' not in traffic and now >= load_end:
                    traffic['after_measure'] = traffic_sample(metrics_ports)
                if now >= load_end and not args.full_drain and adaptive_drain.poll(observers):
                    early = True
                    break
                time.sleep(.01)
            list(pool.map(lambda root: proofs.freeze_mysticeti(root, processes), directories))
            traffic['final'] = traffic_sample(metrics_ports)
    finally:
        stop(processes)
    result = dict(hosts={}, adaptive_drain=dict(ready=[i for i in origins if adaptive_drain.ready(observers[i])],
                                                release_sent=origins if early else [], errors={}, max_us=5_000_000))
    reports = []
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        for i,(state,report) in enumerate(pool.map(verify_one, requests)):
            result['hosts'][i] = dict(result=state)
            reports.append(report)
    replica_evidence.native_finish(result,'mysticeti',cfg,nonce,ceremony,reports)
    cohort = result['cohort']
    if (cohort['scheduled'] != args.rate*args.duration or
            cohort.get('warmup',{}).get('scheduled',0) != args.rate*args.warmup or
            not cohort['agreement']['complete_block_prefixes_verified']):
        raise ValueError('native measurement plan or agreement differs')
    summary = dict(protocol='mysticeti-c', scope='loopback', nodes=args.nodes,
                   comparison_eligible=False, status='verified', settings=settings, plan_sha256=plan,
                   receipt_sha256=hashlib.sha256(args.source_build_receipt.read_bytes()).hexdigest(),
                   traffic=traffic_summary(traffic),
                   adaptive_drain=result['adaptive_drain'], cohort=cohort,
                   output_gaps=result['output_gaps'], warmup_us=result.get('warmup_us', 0),
                   replica_evidence_bytes=result['replica_evidence_bytes'])
    import campaign_execute
    import sweep_results
    row = dict(protocol='mysticeti-c', status='completed', nodes=args.nodes,
               rate=args.rate, duration_s=args.duration)
    row['metrics'] = sweep_results.metrics(summary, row)
    summary['throughput_accepted'] = campaign_execute.accepted(row)
    report = out/'summary.json'
    report.write_text(json.dumps(summary,allow_nan=False,indent=2)+'\n')
    if not args.defer_retention:
        experiment_retention.finish(out, report=report, sha256=hashlib.sha256(report.read_bytes()).hexdigest())
    print(json.dumps(dict(nodes=args.nodes, rate=args.rate, early=early, throughput_accepted=summary['throughput_accepted'],
                         **{k:cohort[k] for k in ('scheduled','admitted','completed','unadmitted','admitted_unfinished')})))


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source-build-receipt', type=Path, required=True)
    for flag, default in [('nodes',4),('rate',101),('warmup',1),('duration',3),
                          ('useful-bytes',25),('delta-ms',2000),('jobs',3)]:
        parser.add_argument('--'+flag, type=int, default=default)
    parser.add_argument('--full-drain',action='store_true',help='Exercise the five-second fallback without early release')
    parser.add_argument('--defer-retention', action='store_true', help=argparse.SUPPRESS)
    run(parser.parse_args())

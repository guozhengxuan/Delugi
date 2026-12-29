#!/usr/bin/env python3
"""Four local replicas, unshaped loopback, no remote or build actions."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import sys
import traceback

import run_sweep
import campaign_execute as engine
import run_counterpart_local as local
import sweep_results
import counterpart_artifacts
import experiment_retention
import trial_storage

ROOT = Path(__file__).resolve().parents[1]
PROTOCOLS = ('delugi', 'commit-moonshot', 'mysticeti-c', 'autobahn', 'simpleit-mempool')


def plan_for(protocol, rate, paper):
    settings = json.loads((ROOT/'benchmark/parameters.controller-six.example.json').read_text())
    settings['bench'].update(protocols=[protocol], nodes=[4], rate=[rate])
    node = settings['node']
    node.pop('host_vcpus')
    node.pop('tcp_window')
    options = node['protocol_options'][protocol]
    if protocol == 'simpleit-mempool':
        options['author_collected'] = True
    node['protocol_options'] = {protocol: options}
    settings['specification']['paper_repository'] = str(paper.resolve(strict=True))
    return run_sweep.plan_for(settings)


def save(path, data):
    path.write_text(json.dumps(data, indent=2, allow_nan=False)+'\n')


def run_cell(plan, row, manifest, base):
    protocol, rate = row['protocol'], row['rate']
    bins, stamp = counterpart_artifacts.verify_receipt(manifest, protocol)
    if stamp['format'] != counterpart_artifacts.UNIFIED_FORMAT:
        raise ValueError('unified release receipt required')
    if protocol in ('delugi', 'commit-moonshot'):
        local.execute(local.prepare(plan['config'], protocol, 'healthy', 4, rate, manifest, base), base)
        return sweep_results.local_result(protocol, base/'trial')
    resolved = engine.adapters.resolve(plan['config'], protocol, 4, rate, 'healthy', local_ports=True)
    resolved['effective']['network'] = local.local_network(plan['config'], False)
    if protocol == 'mysticeti-c':
        resolved['command'] = [sys.executable, str(ROOT/'scripts/qualify_mysticeti_local.py'),
                               '--source-build-receipt', str(manifest), '--nodes', '4',
                               '--rate', str(rate), '--warmup', '15', '--duration', '30',
                               '--useful-bytes', '25', '--delta-ms', '2000', '--output', str(base/'trial'),
                               '--defer-retention']
        local.execute(resolved, base)
        result = json.loads((base/'trial/summary.json').read_text())
        if result['status'] != 'verified':
            raise ValueError('Mysticeti evidence missing')
        result['status'] = 'completed'
        return result
    return native_cell(plan, resolved, bins, manifest, base)


def autobahn_window(result, directory, settings):
    """Recompute the native full observer's output count without warmup carry-in."""
    from contextlib import closing
    import sqlite3
    from types import SimpleNamespace
    from run_sustained import _matched_window

    path = directory/'cohort-reduction.sqlite'
    if not path.is_file() or path.is_symlink():
        raise ValueError('missing expected Autobahn cohort database')
    cohort = result['reduction']['cohort']
    start, duration = settings['warmup']*1_000_000, settings['duration']*1_000_000
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=ro&immutable=1', uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        ledgers = {i: dict(window_start_us=a, window_end_us=b, observed_us=c)
                   for i,a,b,c in db.execute('SELECT replica,start,end,observed FROM windows WHERE correct=1')}
        if set(ledgers) != set(range(4)) or any(
                (r['window_start_us'], r['window_end_us']) != (start, start+duration) for r in ledgers.values()):
            raise ValueError('unexpected Autobahn measurement window')
        _matched_window(SimpleNamespace(db=db, ledgers=ledgers), cohort, duration, start, settings['useful_bytes'])
    result['warmup_us'] = start
    result.pop('output_gaps', None)
    return sweep_results.with_output_gaps(result, directory)


def native_cell(plan, resolved, bins, manifest, base):
    import remote_native as remote
    protocol = resolved['protocol']
    controls = engine.native_settings(resolved)
    controls.pop('network')
    settings = remote.native.settings(controls, 4, protocol)
    if protocol == 'autobahn':
        # The native full local observer slices the schedule at the declared
        # window even for the equal-rate (non-compact) arrival generator.
        if (settings['rate'] % 4 or not settings['threshold_signatures']
                or settings['use_fast_path']):
            raise ValueError('expected equal-rate threshold Autobahn with slow path')
        resolved['command'] = [sys.executable, str(ROOT/'scripts/baselines/autobahn.py'),
                               '--source-build-receipt', str(manifest), '--nodes', '4',
                               '--threshold-signatures', '--no-fast-path', '--cohort-observer', 'full',
                               '--output', str(base/'trial')]
        for field in ('rate', 'warmup', 'duration', 'drain', 'useful_bytes', 'bound_ms',
                      'batch_bytes', 'view_timeout_ms', 'fast_path_timeout_ms', 'tokio_workers'):
            resolved['command'].extend(['--'+field.replace('_','-'), str(settings[field])])
        resolved['command'].extend(['--ingress-batch-ms', str(settings['batch_ms'])])
        if settings.get('preconnect'):
            resolved['command'].append('--preconnect')
        local.execute(resolved, base)
        result = sweep_results.local_result(protocol, base/'trial')
        return autobahn_window(result, base/'trial', settings)
    if protocol != 'simpleit-mempool' or not settings['author_collected']:
        raise ValueError('expected Simple-IT author-collected threshold lanes')
    base.mkdir(mode=0o700)
    save(base/'resolved.json', resolved)
    return simpleit(plan, bins, manifest, base, settings)


def simpleit(plan, bins, manifest, base, settings):
    """Run the same validator, readiness, evidence and signature checks as WAN, on loopback."""
    import concurrent.futures
    import secrets
    import tempfile
    import time
    import remote_native as remote
    import replica_evidence
    from baselines import simpleit_remote
    protocol = 'simpleit-mempool'
    nonce = secrets.token_hex(16)
    roots = [base/f'host-{i}' for i in range(4)]
    requests = []
    generated = {}
    binaries = {name: str(path) for name, path in bins.items()}
    with tempfile.TemporaryDirectory(dir=base) as private:
        ceremony = Path(private)
        selected = simpleit_remote.generate(protocol, ceremony, ['127.0.0.1']*4, binaries, settings, nonce)
        for i, root in enumerate(roots):
            root.mkdir(mode=0o700)
            for source in selected[i]:
                path = root/source.relative_to(ceremony)
                path.parent.mkdir(parents=True, exist_ok=True)
                data = source.read_bytes()
                if path.suffix == '.json':
                    data = data.replace(str(ceremony).encode(), str(root).encode())
                path.write_bytes(data)
                path.chmod(0o600)
            # Different host directories replace the shared absolute path
            # used by separate VMs. Rebind the per-host workload digest.
            fixture = root/'fixture'
            config = fixture/'public-config.json'
            public = json.loads(config.read_bytes())
            public['replicas'][i]['workload_sha256'] = remote.prep.sha(fixture/f'workload-{i}.json')
            save(config, public)
            generated[str(i)] = dict(authority=simpleit_remote.authority(fixture, i),
                                     threshold_public_sha256=remote.threshold.public_hash(fixture))
            requests.append(dict(protocol=protocol, nonce=nonce, plan_sha256=plan['plan_sha256'],
                                 settings=settings, host=dict(replica=i, native_binaries={
                                     name: dict(path=path) for name, path in binaries.items()})))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        preflight = dict(local_receipt_sha256=remote.prep.sha(manifest))
        futures = [pool.submit(simpleit_remote.run_host, request, root, preflight)
                   for request, root in zip(requests, roots)]
        try:
            deadline = time.monotonic()+settings['startup_seconds']
            while not all((root/'readiness.json').is_file() for root in roots):
                for future in futures:
                    if future.done():
                        raise RuntimeError(f'Simple-IT exited before ready with code {future.result()}')
                if time.monotonic() > deadline:
                    raise TimeoutError('Simple-IT local readiness deadline')
                time.sleep(.02)
            for request, root in zip(requests, roots):
                remote.publish_startup(root, 'arm.json', remote.startup_identity(request) | dict(
                    state='arm_requested', readiness_sha256=remote.prep.sha(root/'readiness.json')))
            # Reuse the host replay bound. All hosts share one deadline,
            # including warmup, freeze and verified evidence collection.
            import evidence_progress
            budget = evidence_progress.limits(evidence_progress.population(settings))
            final = (time.monotonic() + 2 * settings['startup_seconds'] + settings['duration']
                     + settings['drain'] + 10 + budget['supervisor_tail_s'])
            for future in concurrent.futures.as_completed(futures, timeout=max(0, final-time.monotonic())):
                if future.result() != 0:
                    raise RuntimeError('Simple-IT host verification failed')
        except BaseException:
            for request, root in zip(requests, roots):
                remote.publish_startup(root, 'abort.json', remote.startup_identity(request) | dict(
                    state='abort_requested'))
            raise
    hosts = {i:dict(result=json.loads((root/'result.json').read_bytes())) for i,root in enumerate(roots)}
    reports = [replica_evidence.native_report(root, request, hosts[i]['result'])
               for i,(root,request) in enumerate(zip(roots,requests))]
    result = dict(hosts=hosts)
    replica_evidence.native_finish(result, protocol, settings, nonce, generated, reports)
    result.update(status='completed', protocol=protocol)
    save(base/'summary.json', {key:value for key,value in result.items() if key != 'hosts'})
    return result


def local_metrics(result, row):
    """Retain local traffic windows only when native evidence separates warmup."""
    from campaign_traffic import count
    metrics = sweep_results.metrics(result, row)
    if metrics is None or metrics.get('traffic_measurement_written_bytes') is not None:
        return metrics
    protocol, nodes = row['protocol'], row['nodes']
    if protocol == 'autobahn':
        ledger = result.get('traffic_ledger') or {}
        processes = ledger.get('per_process', [])
        end = (row['warmup_s'] + row['duration_s'])*1_000_000
        if len(processes) != nodes*2 or any(count(p.get('observed_us', 0)) < end for p in processes):
            return metrics  # Each primary and worker must have sampled the whole window.
        window = sum(count(p['window_written_bytes']) for p in processes)
        total = sum(count(p['written_bytes']) for p in processes)
        if (any(p['window_written_bytes'] > p['written_bytes'] for p in processes)
                or window != ledger['measurement_written_bytes'] or total != ledger['whole_run_written_bytes']):
            raise ValueError('Autobahn native window counters disagree')
        boundary = ledger['includes']
        quality = 'native per-operation window filtering'
    elif protocol == 'mysticeti-c':
        from qualify_mysticeti_local import traffic_summary
        ledger = result.get('traffic') or {}
        samples = ledger.get('samples', {})
        if any(len(samples.get(k, [])) != nodes for k in ('before_load', 'before_measure', 'after_measure', 'final')):
            return metrics
        if traffic_summary(samples) != ledger:
            raise ValueError('Mysticeti sampled traffic counters disagree')
        window = count(ledger['measurement_written_bytes'])
        total = count(ledger['through_final_sample_bytes'])
        metrics['traffic_load_written_bytes'] = count(ledger['load_including_warmup_bytes'])
        boundary = ledger['boundary']
        quality = 'sampled host-local scrape boundaries'
    else:
        return metrics
    metrics.update(traffic_measurement_written_bytes=window, traffic_sampled_total_written_bytes=total,
                   traffic_window_quality=quality, traffic_boundary=boundary,
                   traffic_mbps_per_replica=window * 8 / row['duration_s'] / nodes / 1e6)
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--paper-repository', type=Path, default=ROOT/'results/local/healthy-8vcpu/spec-dec17')
    parser.add_argument('--protocols', nargs='+', choices=PROTOCOLS, default=PROTOCOLS)
    parser.add_argument('--rates', nargs='+', type=int, choices=(10000, 25000), default=(10000, 25000))
    parser.add_argument('--plan-only', action='store_true')
    args = parser.parse_args()
    if not args.plan_only:
        if not args.manifest or not args.output:
            parser.error('a matching --manifest and fresh --output are required')
        manifest = args.manifest.resolve(strict=True)
        out = args.output.resolve()
        out.mkdir(parents=True, exist_ok=False)
    rows = []
    for protocol in args.protocols:
        for rate in args.rates:
            plan = plan_for(protocol, rate, args.paper_repository)
            row = engine.trial_row(plan['trials'][0], plan)
            if args.plan_only:
                print(json.dumps(row))
                continue
            row.update(comparison_eligible=False, scope='unshaped-loopback',
                       receipt_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(),
                       accepted=False)
            name = f'{protocol}-{rate}'
            save(out/(name+'-plan.json'), plan)
            try:
                result = run_cell(plan, row, manifest, out/name)
                sweep_results.check_controls(result, row, plan['config']['protocol_options'][protocol])
                cohort = result.get('reduction', result)['cohort']
                if cohort['warmup']['scheduled'] != rate*15:
                    raise ValueError('warmup population differs')
                row.update(status=result['status'], metrics=local_metrics(result, row))
                row['accepted'] = engine.accepted(row)
            except Exception as exc:
                row.update(status='failed', metrics=None, error=str(exc))
                (out/(name+'-error.log')).write_text(traceback.format_exc())
            rows.append(row)
            save(out/'gate.json', rows)
            # Even a rejected throughput point is a valid measurement after
            # verification. Unverified and interrupted cells remain recoverable.
            if row['status'] in sweep_results.SUCCESS and row.get('metrics'):
                report = out/name/'qualification.json'
                trial_storage.write_result(report, row)
                experiment_retention.finish(out/name, report=report, sha256=hashlib.sha256(report.read_bytes()).hexdigest())
            print(json.dumps(row), flush=True)
    return int(any(not row['accepted'] for row in rows))


if __name__ == '__main__':
    os.umask(0o077)
    sys.exit(main())

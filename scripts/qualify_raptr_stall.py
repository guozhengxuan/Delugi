#!/usr/bin/env python3
"""Offline four-replica Raptr qualification with an optional owned SIGSTOP.

A unified release and its build receipt are required. All clocks use the
local monotonic host clock. The stopped trial always targets replica 3,
from measurement second two through (at least) second seventeen.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import signal
import threading
import time

import campaign_execute as campaign
import experiment_retention
import replica_evidence as evidence
import run_raptr_shared_local as native
import run_raptr_sustained as sustained
from evaluation_parameters import WAN_TRANSPORT

IDS = (0, 1, 2, 3)
WARMUP_US = 15_000_000
MEASURE_S = 30
LOAD_US = WARMUP_US + MEASURE_S * 1_000_000
STALL_US = 15_000_000
CAP = 12 * (1 << 20) // 10  # 1.2 MiB per remote peer, rounded down
# Reserve room for 2 * 4Δ of withheld decisions at 2,500 tx/s.
# Ingress credit is held until commit. The old 4096-entry bound covers
# only 1.64 s. This is a local profile, not a production default.
INGRESS = 65_536
OPTIONS = {
    'limits': dict(ingress_capacity=INGRESS),
    'scheduling': dict(tokio_workers=4, rayon_workers=4, disable_lifo_slot=True,
                       offload_publication=True),
    'network_pipeline': dict(split_streams=True, parallel_verification=True),
    'output_verification': dict(verify_on_ingest=True, parallel=True, prioritize_publication=True),
    # Keep native 500-transaction batches, 150 ms cadence and receive
    # bounds. One batch admits at most 3333/s, below 6250 per origin.
    # Allow up to the existing 2000-transaction receiver ceiling per pull.
    'quorum_store': dict(batch_generation_poll_interval_ms=150,
                         sender_max_num_batches=4, sender_max_total_txns=2000),
    'latency_trace': dict(max_events=250000),
}


def config(root, rate, stall, *, preview=False):
    if rate not in (10_000, 25_000) or (stall and rate != 10_000):
        raise ValueError('expected healthy 10k or 25k, or SIGSTOP 10k')
    transport = dict(WAN_TRANSPORT, preconnect=True)
    if stall:
        transport['max_outstanding_bytes'] = CAP * (len(IDS) - 1)
    addresses = [f'127.0.0.1:{31000+i}' for i in IDS] if preview else None
    return sustained.make_config(
        root, nodes=len(IDS), rate=rate, useful_bytes=25, delta_ms=2000, addresses=addresses,
        duration_ms=LOAD_US // 1000, drain_ms=5000, transport=transport, node_options=OPTIONS)


def controlled_stop(child, measure_start, stop, path):
    target = measure_start + 2_000_000
    if child.id != 3 or stop.wait(max(0, target - native.clock_us()) / 1e6):
        raise RuntimeError('cancelled or incorrect pause target')
    resumed = False
    try:
        observed = child.pause(timeout=3)
        observed.update(target_us=target, requested_pause_us=STALL_US)
        native.atomic_json(path, observed)
        # Measure from confirmed suspension. Do not mistake signal issue for
        # actual delivery. Early cancellation still resumes the owned group.
        remaining = observed['stop_observed_us'] + STALL_US - native.clock_us()
        cancelled = stop.wait(max(0, remaining) / 1e6)
        child.resume(observed, timeout=3)
        resumed = True
        native.atomic_json(path, observed)
        if (cancelled or observed['status'] != 'completed'
                or observed.get('resume_outcome') != 'running_observed'
                or observed['stop_sent_us'] < target
                or observed['observed_paused_lower_bound_us'] < STALL_US
                or observed['resume_observed_us'] >= measure_start + MEASURE_S * 1_000_000):
            raise RuntimeError('pause or observed recovery did not span the required interval')
        return observed
    finally:
        if not resumed and child.process.poll() is None:
            child.owned.send(signal.SIGCONT)


def supervise(binary, root, cfg, run):
    children, cleanup = [], []
    deadline = time.monotonic() + 600
    path = root / 'config.json'
    try:
        native.run_command(binary, ['--protocol', 'raptr', '--keygen', cfg['key_directory'],
                                    '--nodes', '4'], root, 'keygen', deadline)
        Path(cfg['output_directory']).mkdir()
        for i in IDS:
            children.append(native.Child(binary, path, i, root))
        ready = native.wait_ready(children, cfg, run['config_sha256'],
                                  min(deadline, time.monotonic() + 240), root)
        run['arm'] = native.arm(cfg, run['config_sha256'], ready)
        start = run['arm']['epoch_us'] + WARMUP_US
        stop = threading.Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(controlled_stop, children[3], start, stop, root / 'pause.json') if run['stall'] else None
            try:
                # Use the full drain for replay and prefix recovery, even if
                # all four submitting origins happen to report completion.
                run['completion'] = native.await_completion(
                    children, IDS, deadline, root, rss_limit=12 << 30, disk_limit=32 << 30)
            finally:
                stop.set()
            if job is not None:
                run['pause'] = job.result()
    finally:
        for child in reversed(children):
            try:
                cleanup.append(child.finish())
            except Exception as error:
                cleanup.append(dict(id=child.id, error=str(error)))
        run['cleanup'] = cleanup
        native.atomic_json(root / 'lifecycle.json', run)
    if (len(cleanup) != len(IDS) or any(
            c.get('exit_code') != 0 or c.get('cleanup', {}).get('status') != 'completed'
            or c.get('cleanup', {}).get('remaining') != [] for c in cleanup)):
        raise RuntimeError('native process failure or cleanup unconfirmed')


def assess(cohort, rate, traffic):
    metrics = campaign.metrics(dict(cohort=cohort, traffic=traffic, warmup_us=WARMUP_US), 'raptr')
    metrics.update(measurement_completion_count=cohort['window']['completion_count'],
                   unadmitted=cohort['unadmitted'], admitted_unfinished=cohort['admitted_unfinished'],
                   latency=cohort['admission_to_output'])
    samples = metrics['stability']['samples']
    metrics['second_half_pending_growth'] = samples[-1]['pending_admitted'] - samples[5]['pending_admitted']
    metrics['second_half_growth_limit'] = rate * MEASURE_S / 2 * .01
    metrics['accepted'] = metrics['measurement_completion_count'] > 0 and campaign.accepted(
        dict(status='completed', rate=rate, duration_s=MEASURE_S, metrics=metrics))
    return metrics


def verdict(summaries, gate, stall):
    reasons = []
    if not gate['accepted']:
        reasons.append('measured cohort failed campaign acceptance')
    for i, row in enumerate(summaries):
        if row['highest_round'] < 4:
            reasons.append(f'replica {i} did not reach round four')
        if row['terminal_error'] is not None or row['resource_exhaustions']:
            reasons.append(f'replica {i} recorded terminal transport failure')
        if stall and i != 3:
            if min(row['admitted'], row['completed']) * 100 < 99 * row['scheduled']:
                reasons.append(f'origin {i} did not meet 99% coverage')
    if stall:
        # Prefix equality over every shared section is enforced separately
        # during native replay and reduction. An empty prefix cannot pass.
        common = min(s['sections_at_window_end'] for s in summaries[:3])
        if common == 0 or summaries[3]['sections'] < common:
            reasons.append('peer 3 did not reach the healthy end-of-measurement prefix by freeze')
        if not any(s['peers']['3']['stalls'] for s in summaries[:3]):
            reasons.append('the stop never exercised outbound isolation')
    return reasons


def summarize(root, cfg, run, proof):
    epoch = run['arm']['epoch_us']
    end = epoch + LOAD_US
    reports, summaries, traffic = [], [], {}
    if (proof.get('native_output_overlapping_prefixes_agree') is not True
            or [p['signer'] for p in proof['replicas']] != list(IDS)):
        raise ValueError('native overlapping-prefix evidence missing')
    for i, verified in enumerate(proof['replicas']):
        directory = root / 'replicas' / f'node-{i}'
        body = native.bounded_json(directory / 'final.json')['body']
        profile = native.bounded_json(directory / 'effective-profile.json')
        transport = body['transport']
        if (body['epoch_us'] != epoch or body['deadline_us'] != end + 5_000_000
                or profile.get('qs_verification_lanes') != 3 or profile['tokio_workers'] != 4
                or profile.get('consensus_verification_lanes') != 3
                or cfg['limits']['ingress_capacity'] != INGRESS
                or any(profile['quorum_store'].get(k) != v for k, v in OPTIONS['quorum_store'].items())
                or profile['mempool_policy'] != 'benchmark_fifo' or profile['batch_policy'] != 'native'
                or transport['limits']['streams_per_peer'] != 3
                or (run['stall'] and transport['limits']['retained_outbound_bytes_per_peer'] != CAP)):
            raise ValueError('effective execution profile differs from requested qualification')
        item = evidence.raptr_report(root, i, verified, cfg, warmup_us=WARMUP_US)
        report = item['report']
        if (verified['sections'] != len(report['prefix'])
                or verified['admitted'] != item['counts']['admitted']
                or verified['origin_completed'] != item['counts']['completed']):
            raise ValueError('receipt populations differ from authenticated replay')
        reports.append(report)
        traffic[str(i)] = item['traffic']
        offered = sum(1 for row in sustained.journal(directory / 'requests.jsonl', max_line=16384)
                      if row['planned_us'] >= epoch + WARMUP_US and row.get('offered_us') is not None)
        if not report['admitted'] <= offered <= report['scheduled']:
            raise ValueError('invalid measured offered cohort')
        sections_end = sum(1 for row in sustained.journal(
            directory / 'output.jsonl', max_rows=900_000, max_bytes=cfg['limits']['max_journal_bytes'])
                           if row['append_us'] < end)
        peers = {key: row['isolation'] for key, row in transport['peers'].items()}
        if (set(peers) != {str(n) for n in IDS if n != i}
                or any(len(p['by_stream']) != 3 for p in peers.values())):
            raise ValueError('missing peer or route counters')
        summaries.append(dict(
            origin=i, highest_round=item['highest_round'], sections_at_window_end=sections_end,
            sections=len(report['prefix']), terminal_error=body['async_transport']['terminal_error'],
            resource_exhaustions=transport['resource_exhaustions'], peers=peers, offered=offered,
            scheduled=report['scheduled'], admitted=report['admitted'], completed=report['completed'],
            measured_outputs=report['gaps']['outputs'], qs_verification_lanes=profile['qs_verification_lanes']))
    cohort = evidence.finish({}, reports, 'raptr', cfg['run_id'], cfg['finite_workload']['counts'],
                             LOAD_US, 25, warmup_us=WARMUP_US)
    if cohort['scheduled'] != run['rate'] * MEASURE_S:
        raise ValueError('measurement population mismatch')
    native.atomic_json(root / 'cohort.json', cohort)
    native.atomic_json(root / 'traffic.json', traffic)
    native.atomic_json(root / 'origin-reports.json', reports)
    run['origins'] = summaries
    run['warmup'] = cohort['warmup']
    run['metrics'] = assess(cohort, run['rate'], traffic)
    offered = sum(s['offered'] for s in summaries)
    run['metrics'].update(actual_offered=offered, actual_offered_tps=offered / MEASURE_S)
    gate = run['metrics']
    if run['stall']:
        protected = evidence.merge(reports[:3], 'raptr', cfg['run_id'],
                                   [run['rate'] * MEASURE_S // 4] * 3, MEASURE_S * 1_000_000, 25)
        gate = assess(protected, run['rate'] * 3 // 4, {str(i): traffic[str(i)] for i in range(3)})
        run['protected_origins_0_to_2'] = gate
    run['no_go_reasons'] = verdict(summaries, gate, run['stall'])


def execute(binary, receipt, root, rate, stall):
    root = root.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    run = dict(schema=1, protocol='raptr', nodes=4, status='running', rate=rate, stall=stall,
               comparison_eligible=False, scope='local unshaped loopback', driver_sha256=native.sha256(__file__),
               warmup_s=15, duration_s=MEASURE_S, drain_s=5, qualified=False)
    try:
        stamp, run['artifact'] = native.archive_build(binary, receipt, root / 'artifact')
        if stamp.get('format') != 'delugi-unified-build-v1' or stamp.get('profile') != 'release':
            raise ValueError('a verified unified release receipt is required')
        cfg = config(root, rate, stall)
        path = root / 'config.json'
        native.atomic_json(path, cfg)
        run['config_sha256'] = native.sha256(path)
        native.atomic_json(root / 'plan.json', run)
        supervise(binary, root, cfg, run)
        before = sustained.bound_files(cfg, IDS)
        proof = native.verify_archive(binary, path, cfg, IDS, root, time.monotonic() + 1200)
        native.atomic_json(root / 'proof.json', proof)
        summarize(root, cfg, run, proof)
        if (before != sustained.bound_files(cfg, IDS) or native.sha256(path) != run['config_sha256']
                or native.sha256(receipt) != run['artifact']['receipt_sha256']):
            raise ValueError('configuration, build or evidence changed during verification')
        native.validate_build(binary, stamp)
        run.update(status='completed', qualified=not run['no_go_reasons'])
    except BaseException as error:
        run.update(status='failed', error=f'{type(error).__name__}: {error}', qualified=False)
        raise
    finally:
        native.atomic_json(root / 'qualification.json', run)
    report = root / 'qualification.json'
    experiment_retention.finish(root, report=report, sha256=hashlib.sha256(report.read_bytes()).hexdigest())
    return run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rate', required=True, type=int, choices=(10000, 25000))
    parser.add_argument('--stall', action='store_true')
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--receipt', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    if args.stall and args.rate != 10000:
        parser.error('--stall requires --rate 10000')
    if args.check_only:
        print(json.dumps(config(args.output or Path('preview'), args.rate, args.stall, preview=True)))
        return 0
    if not all((args.output, args.binary, args.receipt)):
        parser.error('provide --binary, --receipt and a new --output')
    os.umask(0o077)

    def cancel(*_):
        raise SystemExit('qualification interrupted')

    signal.signal(signal.SIGTERM, cancel)
    result = execute(args.binary.resolve(strict=True), args.receipt.resolve(strict=True),
                     args.output, args.rate, args.stall)
    print(json.dumps({k: result[k] for k in ('status', 'qualified', 'no_go_reasons', 'metrics')}))
    return 0 if result['qualified'] else 2


if __name__ == '__main__':
    raise SystemExit(main())

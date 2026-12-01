#!/usr/bin/env python3
"""Run the archived four-process Raptr workload over a local, per-source WAN delay matrix."""
import argparse
from collections import Counter, defaultdict
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
NOVEMBER = ROOT / 'benchmarks/results/delta-wan-2026-11-18'


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + '\n')


def hash_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_routes(trial, report, correct, matrix):
    """Verify minimum transit using signed node traces after all replicas have stopped."""
    from raptr_latency_decomposition import batch_key, block_key, VOTE_BOUNDARIES
    sends, receives, stages = {}, {}, defaultdict(list)
    for node in correct:
        doc = json.loads((trial / f'replicas/node-{node}/latency-trace.json').read_text())
        if doc['replica'] != node or doc['dropped']:
            raise ValueError('missing or truncated signed replica trace')
        for event in doc['events']:
            kind = event['event']
            if kind in ('batch_broadcast', 'batch_received'):
                key = ('BATCH', batch_key(event['batch']))
            elif kind in ('proposal_emitted', 'proposal_validated'):
                key = ('PROPOSE', block_key(event))
            elif kind in VOTE_BOUNDARIES:
                key = (kind.split('_', 1)[0].upper() + '_VOTE', block_key(event), event['prefix'], event['peer'])
                if kind.endswith('sent') and event['peer'] != node:
                    raise ValueError('native vote signer differs from sender')
            else:
                continue
            if kind.endswith(('broadcast', 'emitted', 'sent')):
                sends.setdefault(key, (node, event['at_us']))
            else:
                receives.setdefault((key, node), event['at_us'])
    for (key, dst), at in receives.items():
        if key in sends:
            src, started = sends[key]
            if src != dst:
                stages[key[0], src, dst].append((at - started) / 1000)
    rows = []
    for src in correct:
        for dst in correct:
            if src == dst:
                continue
            sessions = [x for x in report['connections']
                        if (x['source_replica'], x['destination_replica']) == (src, dst)]
            if not sessions or any(not x['closed'] for x in sessions):
                raise ValueError(f'missing closed {src}->{dst} proxy stream')
            for direction in ('client_to_replica', 'replica_to_client'):
                streams = [x[direction] for x in sessions]
                if (not any(s['forwarded_bytes'] for s in streams)
                        or any(s['queue_capacity_waits'] for s in streams)
                        or any(s['forwarded_chunks'] and s['forward_delay_min_us'] + 1 < 1000 * matrix[src][dst]
                               for s in streams)):
                    raise ValueError(f'proxy timing, capacity or byte coverage failure on {src}->{dst}')
            sender = json.loads((trial / f'replicas/node-{src}/final.json').read_text())['body']
            peer = sender['traffic_windows']['after']['counters']['peers'][str(dst)]
            samples = {}
            for name in ('BATCH', 'PROPOSE', 'QC_VOTE', 'CC_VOTE'):
                values = stages[name, src, dst]
                if not values or min(values) + 0.002 < matrix[src][dst]:
                    raise ValueError(f'{name} {src}->{dst} lacks delayed native trace coverage: {min(values, default=None)}')
                samples[name] = {'count': len(values), 'min_ms': min(values),
                                 'median_ms': statistics.median(values), 'mean_ms': statistics.fmean(values)}
            rows.append({'from': src, 'to': dst, 'configured_delay_ms': matrix[src][dst],
                         'native_legs': samples, 'transport_cumulative_frames_at_window_end':
                         {k: v['full_frames_written'] for k, v in peer['layers'].items()},
                         'proxy_forwarded': {d: sum(x[d]['forwarded_bytes'] for x in sessions)
                                             for d in ('client_to_replica', 'replica_to_client')}})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path, help='verified 6e49f91 source + native dependency archive')
    parser.add_argument('--output', required=True, type=Path, help='new directory for the signed native evidence')
    parser.add_argument('--case', choices=['healthy', 'silent-first-leader'], required=True)
    args = parser.parse_args()
    if platform.system() != 'Darwin':
        parser.error('the archived local native binary and loopback socket shim target macOS')
    source = args.source.resolve()
    sys.path.insert(0, str(source / 'scripts'))
    import run_raptr_sustained as sustained
    import run_raptr_shared_local as native
    if native.ROOT != source or sustained.ROOT != source:
        raise RuntimeError('archived driver must bind and verify its archived source root')
    proxy_spec = importlib.util.spec_from_file_location('regional_delay', SCRIPTS / 'run_tcp_delay.py')
    proxy_module = importlib.util.module_from_spec(proxy_spec)
    proxy_spec.loader.exec_module(proxy_module)
    params = json.loads((NOVEMBER / 'parameters.json').read_text())
    matrix_doc = json.loads((NOVEMBER / 'network-matrix.json').read_text())
    rtt = {(e['from'], e['to']): e['median_ms'] for e in matrix_doc['directed_rtt']}
    matrix = [[(rtt[i, j]+rtt[j, i])/4 if i != j else 0 for j in range(4)] for i in range(4)]
    catalog = json.loads((ROOT / 'benchmark/.state/artifacts.json').read_text())['common']['local_verifier']
    binary, receipt = Path(catalog['binary']), Path(catalog['build_receipt'])
    if hash_file(binary) != '4e7ceeb1872ae8eba86e850b81f9f8b6ee50301de52d24cf8403dda59d64d06a':
        raise ValueError('archived November macOS comparison binary differs')
    output = args.output.resolve()
    if output.exists():
        raise ValueError('choose a new trial directory')
    output.parent.mkdir(parents=True, exist_ok=True)
    addresses = native.unused_addresses(4)
    original_child = native.Child
    routes = []
    with tempfile.TemporaryDirectory(prefix='raptr-regional-library-') as build:
        library = Path(build) / 'raptr-loopback.dylib'
        subprocess.run(['clang', '-Wall', '-Wextra', '-Werror', '-O2', '-dynamiclib',
                        str(SCRIPTS / 'raptr_loopback_routes.c'), '-o', str(library)], check=True)
        proxy = proxy_module.DelayProxy(addresses, 0, matrix, egress_mbps=params['node']['egress_mbps']).start()
        try:
            listeners = {address for row in proxy.addresses_by_source for address in row}
            if not listeners.isdisjoint(addresses):
                raise ValueError('source proxy and intended backend ports intersect')
            def spawn(binary, config, node, directory):
                def scoped_popen(argv, **kwargs):
                    route = {addresses[t]: proxy.addresses_by_source[node][t] for t in range(4) if node != t}
                    routes.append({'source': node, 'targets_to_proxy': route})
                    kwargs['env']['DYLD_INSERT_LIBRARIES'] = str(library)
                    kwargs['env']['DELUGI_BENCH_LOOPBACK_PEERS'] = ','.join(
                        f"{peer.split(':')[1]}={listener.split(':')[1]}" for peer, listener in route.items())
                    return subprocess.Popen(argv, **kwargs)
                return original_child(binary, config, node, directory, popen=scoped_popen)
            with patch.object(native, 'Child', spawn):
                result = sustained.execute(binary, receipt, output, nodes=4, rate=params['bench']['rate'][0],
                    duration_ms=1000*params['bench']['duration'], drain_ms=1000*params['bench']['drain'],
                    useful_bytes=params['bench']['tx_size'], delta_ms=params['node']['Delta_ms'],
                    case=args.case, addresses=addresses, transport=params['node']['transport'],
                    node_options=params['node']['protocol_options']['raptr'])
        finally:
            proxy.close()
        report = proxy.report()
        write_json(output/'proxy.json', report)
        methods = {'case': args.case, 'regions': matrix_doc['regions'], 'delay_matrix_ms': matrix,
                   'matrix_input_sha256': hash_file(NOVEMBER/'network-matrix.json'),
                   'parameters_sha256': hash_file(NOVEMBER/'parameters.json'), 'artifact_sha256': hash_file(binary),
                   'receipt_sha256': hash_file(receipt), 'proxy_source_sha256': hash_file(SCRIPTS/'run_tcp_delay.py'),
                   'routing_source_sha256': hash_file(SCRIPTS/'raptr_loopback_routes.c'),
                   'routing_library_sha256': hash_file(library), 'per_child_routes': routes,
                   'egress_mbps': params['node']['egress_mbps'], 'native_status': result['status']}
        write_json(output/'routes.json', methods)
        if result['status'] != 'completed':
            raise RuntimeError(f"native run failed: {result.get('error')}, {result.get('cleanup_error')}")
        if not report['thread_stopped'] or len(routes) != 4:
            raise ValueError('proxy thread or node route lifecycle incomplete')
        methods['signed_verified_routes'] = check_routes(output, report, result['correct_replicas'], matrix)
        write_json(output/'routes.json', methods)
        print(json.dumps({'case': args.case, 'status': result['status'], 'output': str(output),
                          'verified_routes': len(methods['signed_verified_routes'])}))


if __name__ == '__main__':
    main()

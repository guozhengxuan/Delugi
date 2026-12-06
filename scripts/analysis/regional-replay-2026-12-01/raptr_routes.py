"""Reduce both local Raptr reruns to per-edge native delays and shutdown accounting."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'scripts'))
from run_raptr_regional_replay import check_routes


def read(path):
    return json.loads(path.read_text())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def summary(root):
    routes, proxy, result = (read(root/name) for name in ('routes.json', 'proxy.json', 'manifest.json'))
    correct = result['correct_replicas']
    assert result['status'] == 'completed' and result['authentication']['verified_signers'] == correct
    cells = check_routes(root, proxy, correct, routes['delay_matrix_ms'])
    assert cells == routes['signed_verified_routes']
    def transport_snapshot(moment, silent_target):
        keys = ('connection_attempts', 'established_connections', 'connection_failures', 'ack_failures',
                'write_failures', 'incoming_errors', 'retries', 'partial_frame_bytes_written', 'duplicate_frames')
        counters = Counter({k: 0 for k in keys})
        for node in correct:
            body = read(root/f'replicas/node-{node}/final.json')['body']
            for peer, sample in body['traffic_windows'][moment]['counters']['peers'].items():
                if (int(peer) not in correct) == silent_target:
                    counters.update({k: sample[k] for k in keys})
        return counters
    signed_counters = {label: {when: transport_snapshot(when, silent_target) for when in ('before','after','after_shutdown')}
                       for label, silent_target in [('correct_peer', False), ('silent_peer', True)]}
    def proxy_closes(connections):
        residual = {}
        for leg in ('client_to_replica', 'replica_to_client'):
            residual[leg] = sum(c[leg]['read_bytes']-c[leg]['forwarded_bytes'] for c in connections)
        return {'connections': len(connections), 'connections_recording_socket_error': sum(bool(c.get('error')) for c in connections),
                'lifetime_read_minus_successfully_forwarded_bytes': residual,
                'queue_capacity_waits':sum(c[k]['queue_capacity_waits'] for c in connections for k in residual)}
    def peer_type(c):
        return 'correct_peer' if c['source_replica'] in correct and c['destination_replica'] in correct else 'silent_peer'
    keys = ('established_connections','connection_attempts')
    z = signed_counters['correct_peer']['after']
    assert all(z[k] == 0 for k in z if k not in keys), z
    return {'raw_trial_directory':str(root.relative_to(ROOT)), 'sha256': {n: digest(root/n) for n in ('config.json','manifest.json','routes.json','proxy.json')},
            'native_build_sha256':routes['artifact_sha256'], 'source_egress_mbps': routes['egress_mbps'],
            'native_status':result['status'], 'signed_verified_replicas': correct,
            'proxy_closed': proxy['thread_stopped'] and all(c['closed'] for c in proxy['connections']),
            'proxy_process_lifetime': {k: proxy_closes([c for c in proxy['connections'] if peer_type(c) == k]) for k in signed_counters},
            'signed_transport_snapshots': signed_counters,
            'native_remote_legs_matched_by_identity': {name:sum(c['native_legs'][name]['count'] for c in cells)
                    for name in cells[0]['native_legs']}, 'correct_to_correct_routes':cells}


def fault_timeline(root):
    attempts, pending = {}, []
    for f in sorted((root/'replicas').glob('node-*/final.json')):
        body = read(f)['body']
        node = body['id']
        start = body['epoch_us']
        events = read(f.parent/'latency-trace.json')['events']
        for e in events:
            if e['event'] in ('proposal_emitted','proposal_validated','qc_vote_sent','cc_vote_sent','committed'):
                timings = attempts.setdefault(e['round'],{}).setdefault(e['event'],{})
                timings.setdefault(node,round((e['at_us']-start)/1_000_000, 6))
        with (f.parent/'requests.jsonl').open() as journal:
            for line in journal:
                tx = json.loads(line)
                if tx['admitted_us'] is not None and tx['first_materialized_us'] is None:
                    pending.append((tx['planned_us']-start)/1_000_000)
    return {'clock':'seconds since each local load epoch', 'round_first_observed_times':dict(sorted(attempts.items())),
            'unfinished_requests':len(pending), 'unfinished_planned_seconds_range':[min(pending), max(pending)] if pending else None}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw', type=Path, default=ROOT/'results/local/regional-replay-20261201')
    p.add_argument('--output', type=Path, default=HERE/'raptr-routes.json')
    args=p.parse_args()
    out={case:summary(args.raw.resolve()/f'raptr-{case}') for case in ['healthy','silent-first-leader']}
    remote = ROOT/'benchmark/.state/runs/delta-wan-20261118/trials/e29fe2ddd0dc409b444f0af8'
    out['silent_rounds'] = {'local':fault_timeline(args.raw/'raptr-silent-first-leader'), 'november':fault_timeline(remote)}
    args.output.write_text(json.dumps(out, indent=2)+'\n')

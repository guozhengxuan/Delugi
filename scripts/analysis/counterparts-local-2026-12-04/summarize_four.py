"""Reconstruct a local counterpart matrix report from the native trial manifests."""
import argparse
import hashlib
import json
from pathlib import Path


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def summarize(matrix):
    index = json.loads((matrix/'index.json').read_bytes())
    trials = {}
    for name, status in index['trials'].items():
        trial = matrix / name
        path = trial / 'trial/manifest.json'
        m = json.loads(path.read_bytes())
        config = json.loads((trial/'resolved.json').read_bytes())
        profile = config['protocol']
        expected_status = 'verified' if profile == 'commit-moonshot' else 'completed'
        if status != 'finished' or m['status'] != expected_status:
            raise ValueError(f'incomplete native run {name}')
        if profile == 'commit-moonshot':
            proof = m['reduction']
            coverage = {int(i) for i in proof['observers']}
            if coverage != set(m['controls']['active']) or not m['archive_sha256']:
                raise ValueError(f'incomplete signed observer set in {name}')
            trials[name] = {
                'profile': profile, 'case': config['case'], 'manifest_sha256': sha(path),
                'effective': config['effective'], 'scheduled': proof['planned_requests'],
                'origin_completed': proof['origin_local_delivered'], 'unfinished': proof['missing_at_origins_by_freeze'],
                'all_planned_at_all_observers': proof['all_planned_materialized_at_every_observer'],
                'completed_only_origin_scheduled_to_output_us': proof['latency_us'],
                'observers': proof['observers'], 'view_one_timeout_observers': m['view_one_timeout_observers'],
                'archive_sha256': m['archive_sha256'], 'native_verifier_stdout_sha256': m['verified_native_output_sha256'],
                'separately_recorded_admission_time': False,
            }
            if 'offline_reduction' in m:
                recovery = m['offline_reduction']
                trials[name]['original_failed_manifest_sha256'] = recovery['original_manifest_sha256']
                trials[name]['offline_reducer_sha256'] = recovery['reducer_sha256']
            continue
        if profile.startswith('simpleit'):
            public = m['public_archive']
            if not (public['verified'] and public['exact_header_prefix_agreement'] and m['reduction']['prefix_agreement']):
                raise ValueError(f'unverified prefix in {name}')
            observers = {r['id']: {'transactions': r['first_seen_transactions'], 'transaction_sha256': r['ordered_transaction_sha256'],
                                   'distinct_decide_quorums': r['distinct_decide_quorums'], 'timeouts': len(r['timeout_rounds'])}
                         for r in public['replicas'] if r['verified']}
            if len(observers) != len(m['run']['correct']):
                raise ValueError(f'missing correct observer in {name}')
            metrics = m['reduction']['metrics']
            traffic = m['reduction']['traffic']
            written, boundary = traffic['measurement_written_bytes'], traffic['scope']
        elif profile in ('autobahn', 'autobahn-blips'):
            proof = m['native_output_evidence']
            if proof['profile'] != profile or not m['agreement']['replicas_agree_on_common_prefix']:
                raise ValueError(f'unverified prefix in {name}')
            observers = {r['id']: {'transactions': r['transactions'], 'transaction_sha256': r['output_sha256'],
                                   'fast_slots': r['fast_slots'], 'slow_slots': r['slow_slots']} for r in proof['replicas']}
            metrics = m['cohort']
            written, boundary = m['comparison']['replica_tcp_written_bytes'], m['comparison']['traffic_boundary']
        elif profile == 'mysticeti-c':
            proof = m['native_wal_prefix_fidelity']
            if proof['status'] != 'verified' or not m['compact_output_agreement']['replicas_agree_on_common_prefix']:
                raise ValueError(f'unverified native WAL prefix in {name}')
            observers = {key: {'transactions_including_attacker': row['native_output_count'], 'output_hash': row['output_hash'],
                               'wal_sha256': row['wal_sha256']} for key, row in proof['per_replica'].items()}
            metrics = m['cohort']
            written, boundary = m['comparison']['replica_tcp_written_bytes'], m['comparison']['traffic_boundary']
        else:
            raise ValueError(f'unexpected profile {profile}')
        trials[name] = {'profile': profile, 'case': config['case'], 'manifest_sha256': sha(path),
                        'effective': config['effective'], 'scheduled': metrics['scheduled'], 'admitted': metrics['admitted'],
                        'origin_completed': metrics['completed'], 'unfinished': metrics['unfinished'],
                        'admission_to_output_p50': metrics['admission_to_output']['p50'],
                        'scheduled_to_output_p50': metrics['scheduled_to_output']['p50'],
                        'written_bytes': written, 'traffic_boundary': boundary, 'observers': observers}
        if profile == 'mysticeti-c':
            trials[name]['all_correct_honest'] = metrics['all_correct_collection']['completed']
    return {'schema': 1, 'config_sha256': index['config_sha256'], 'bundle_manifest_sha256': index['manifest_sha256'],
            'matrix_index_sha256': sha(matrix/'index.json'), 'trials': trials}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('matrix', type=Path)
    args = p.parse_args()
    print(json.dumps(summarize(args.matrix), sort_keys=True, indent=2))

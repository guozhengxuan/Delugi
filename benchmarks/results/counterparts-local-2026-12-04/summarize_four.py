"""Reconstruct the December four-profile report from the local matrix's native manifests."""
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
        if status != 'finished' or m['status'] != 'completed':
            raise ValueError(f'incomplete native run {name}')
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
        else:
            raise ValueError(f'unexpected profile {profile}')
        trials[name] = {'profile': profile, 'case': config['case'], 'manifest_sha256': sha(path),
                        'effective': config['effective'], 'scheduled': metrics['scheduled'], 'admitted': metrics['admitted'],
                        'origin_completed': metrics['completed'], 'unfinished': metrics['unfinished'],
                        'admission_to_output_p50': metrics['admission_to_output']['p50'],
                        'scheduled_to_output_p50': metrics['scheduled_to_output']['p50'],
                        'written_bytes': written, 'traffic_boundary': boundary, 'observers': observers}
    return {'schema': 1, 'config_sha256': index['config_sha256'], 'bundle_manifest_sha256': index['manifest_sha256'],
            'matrix_index_sha256': sha(matrix/'index.json'), 'trials': trials}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('matrix', type=Path)
    args = p.parse_args()
    print(json.dumps(summarize(args.matrix), sort_keys=True, indent=2))

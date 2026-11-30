"""Recheck the frozen healthy Mysticeti WAL after fixing short mapping-tail padding."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'scripts/baselines'))
import mysticeti_receipts
import mysticeti_wal


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def audit(raw, scratch):
    manifest = raw/'manifest.json'
    original_hash = sha(manifest)
    run = json.loads(manifest.read_text())
    if run['status'] != 'failed' or run['error'] != 'incomplete WAL entry before frozen prefix':
        raise ValueError('expected the original failed healthy native verification')
    files = {row['path']: row for row in run['files']}
    correct = run['settings']['correct_replicas']
    if correct != [0, 1, 2, 3] or run['cohort']['scheduled'] != 3000:
        raise ValueError('unexpected trial population')

    def checked(rel):
        row = files[rel]
        path = raw/rel
        if path.stat().st_size != row['bytes'] or sha(path) != row['sha256']:
            raise ValueError(f'original trial artifact changed: {rel}')
        return path

    keys = mysticeti_wal.committee_keys(checked('genesis/committee.yaml'))
    receipts, proofs = {}, {}
    for replica in correct:
        journal = checked(f'cohort-{replica}.jsonl')
        with journal.open() as stream:
            start = json.loads(stream.readline())
        checked(f'receipt-{replica}/header.json')
        receipt = mysticeti_receipts.load(raw/f'receipt-{replica}', replica, [750]*4, 1, 'full',
                                         start, population_profile='compact-n10-n50-v1')
        receipts[replica] = receipt
        wal = checked(f'genesis/storage-{replica}/wal')
        wal_hash = files[f'genesis/storage-{replica}/wal']['sha256']
        if replica < 3:
            proof = json.loads(checked(f'wal-prefix-{replica}.json').read_text())
        else:
            scratch.mkdir(parents=True, exist_ok=False)
            index = scratch/'replica-3-index.sqlite'
            proof = mysticeti_wal.verify_receipt_prefix(wal, keys, receipt, index,
                                                       journal=journal, expected_wal_sha256=wal_hash)
            proof['derived_index_sha256'] = sha(index)
            proof['derived_index_bytes'] = index.stat().st_size
            index.unlink()
            proof['derived_index_removed'] = True
        if proof['wal_sha256'] != wal_hash or proof['full_journal_sha256'] != files[journal.name]['sha256']:
            raise ValueError('native proof differs from original signed-block WAL or observer journal')
        proofs[replica] = proof

    joined = mysticeti_receipts.bind_wal_fidelity(receipts, proofs, correct)
    if sha(manifest) != original_hash:
        raise ValueError('original trial manifest changed during verification')
    return {'original_manifest_sha256': original_hash, 'original_status': run['status'],
            'original_error': run['error'], 'replayed_replica': 3, 'fresh_workloads': 0,
            'corrected_reader_sha256': sha(Path(mysticeti_wal.__file__)),
            'replay_script_sha256': sha(Path(__file__)),
            'native_order_fidelity': joined, 'replica_proofs': proofs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw', type=Path, required=True)
    parser.add_argument('--scratch', type=Path, required=True, help='New directory for the derived index')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = audit(args.raw, args.scratch)
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(report['native_order_fidelity']['status'])


if __name__ == '__main__':
    main()

"""Run or reduce the integrated Delugi repeat at the December 1 source revision."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from statistics import fmean
import shlex
import subprocess
import sys

REPORTS = Path(__file__).resolve().parent
ROOT = REPORTS.parents[2]
PIN = '21203a1773ae336ad2d7dc4dedbec870559fff05'
CASES = ('healthy', 'silent-first-leader', 'missing-data')
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'benchmark')]
from bench.config import parameters
from campaign_adapters import resolve, local_command
from cohort_store import ShardedArchive
from latency_decomposition import analyze
from phase_delta_comparison import delugi_trial
from run_raptr_shared_local import validate_build


def read(path):
    return json.loads(path.read_text())


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def source(path):
    return {'path': path.relative_to(ROOT).as_posix(), 'sha256': digest(path)}


def fork_evidence(directory):
    log = directory/'fork-tests.log'
    lines = log.read_text().splitlines()
    tests = [line.removeprefix('test ').removesuffix(' ... ok') for line in lines
             if line.startswith('test ') and line.endswith(' ... ok')]
    identities = {name.rsplit('::', 1)[-1] for name in tests}
    assert {'equivocating_leader_cannot_turn_forked_witnesses_into_conflicting_commits',
            'q_valid_forks_with_authenticated_base_materialize_same_log_everywhere',
            'indexed_fork_tree_matches_exhaustive_prefix_oracle',
            'byzantine_forks_overlap_and_lower_targets_emit_every_exact_batch_once'} <= identities
    assert len([line for line in lines if line.startswith('test result: ok.')]) == 2
    return {'log': source(log), 'passing_tests': tests,
            'command': 'cargo test --release --offline --locked -p delugi-core --lib --test pipeline_composition fork'}


def command(directory, case):
    cfg = parameters(read(REPORTS.parent/'delta-wan-2026-11-18/parameters.json'))
    cfg['fault_cases'] = ['missing-data', 'silent-first-leader']
    artifact = {'binary': str(directory/'target/debug/raptr-shared-node'),
                'build_receipt': str(directory/'build/build-receipt.json')}
    return local_command(resolve(cfg, 'delugi', 4, 100, case), artifact,
                         directory/('delugi-'+case), seconds=30, drain=15)


def run(directory):
    if subprocess.check_output(['git', '-C', ROOT, 'rev-parse', 'HEAD'], text=True).strip() != PIN:
        raise ValueError('use the source checkout at '+PIN)
    failures = []
    for case in CASES:
        argv = command(directory, case)
        print('Starting', case, flush=True)
        with (directory/(case+'.console.log')).open('x') as stream:
            result = subprocess.run(argv, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT)
        with (directory/(case+'.launch.json')).open('x') as stream:
            json.dump({'argv': argv, 'exitcode': result.returncode}, stream, indent=2)
        if result.returncode:
            failures.append(case)
        print('Finished', case, result.returncode, flush=True)
    if failures:
        raise RuntimeError('Workload runner errors in '+', '.join(failures))


def missing_evidence(trial, result, snapshots):
    fault = result['fault']
    submissions = fault['authored_workload']['submissions']
    heights = {s['reply']['data']['height'] for s in submissions if s['reply']['ok']}
    ids = {bytes(tx) for s in submissions for tx in s['reply']['data']['transactions']}
    assert fault['replica'] == 0 and fault['peers'] == [1] and heights == {1, 2, 3} and len(ids) == 192
    archive = ShardedArchive(trial/'cohorts/index.json')
    counts = {}
    agreed = None
    for replica in fault['correct_origins']:
        trace = read(trial/f'causal-traces/replica-{replica}.json')
        matches = [event['detail'] for event in trace['events']
                   if event['event'] == 'batch_materialized' and event['detail']['producer'] == 0]
        observed = {row['height']: bytes(row['exact_batch_id']).hex() for row in matches}
        assert set(observed) == heights and len(matches) == len(heights)
        assert agreed is None or agreed == observed
        agreed = observed
        ledger = Counter(bytes(row['exact_batch_id']).hex() for row in archive.rows(replica, 'batches'))
        counts[str(replica)] = {str(h): ledger[identity] for h, identity in observed.items()}
        assert all(n == 1 for n in counts[str(replica)].values())
    omitted = result['fault_accounting']['0']
    assert omitted['BATCH']['messages'] == 3
    return {'faulty_producer': 0, 'omission_target': 1, 'omitted_by_kind': omitted,
            'distinct_fixture_transaction_ids': len(ids), 'fixture_exact_batch_by_height': agreed,
            'signed_materialization_counts_by_correct_replica': counts,
            'target_fetch_messages': snapshots['1']['protocol_by_kind'].get('FETCH', {}).get('messages', 0),
            'target_pending_materialization_at_freeze': snapshots['1']['pending_materialization']}


def reduce(directory, output):
    receipt = directory/'build/build-receipt.json'
    build = read(receipt)
    binary = directory/'target/debug/raptr-shared-node'
    verified = validate_build(binary, build)
    assert {'delugi', 'raptr'} <= set(verified['protocols'])
    old = {r['case']: r for r in read(REPORTS/'processes.json')['rows'] if r['protocol'] == 'delugi'}
    rows = []
    for case in CASES:
        run_dir = directory/('delugi-'+case)
        trial = run_dir/'trial'
        manifest = read(run_dir/'manifest.json')
        result = read(trial/'result.json')
        assert manifest['status'] == result['status'] == 'passed'
        assert manifest['binary_sha256'] == digest(binary)
        assert manifest['shared_build']['receipt_sha256'] == manifest['shared_build_after']['receipt_sha256'] == digest(receipt)
        assert result['cohort_authentication']['verified'] and result['observer_receipt_authentication']['verified']
        assert result['agreement']['all_correct_overlap_prefixes_verified'] and result['causal_trace']['complete']
        assert len({child['pid'] for child in result['children']}) == 4
        assert all(child['exit_code'] == 0 and not child['telemetry_errors'] for child in result['children'])
        assert not result.get('cleanup_errors')
        snapshots = read(trial/'snapshots.json')
        assert set(snapshots) == {'0', '1', '2', '3'} and all(s['quiesced'] for s in snapshots.values())
        stages = analyze(trial/'cohorts/index.json', trial/'causal-traces')
        cohort = result['cohort']
        population = {k: cohort[k] for k in ('scheduled','admitted','completed','unfinished','rejected')}
        assert population['scheduled'] == 3000 and stages['covered'] == population['completed'] and not stages['excluded']
        boundary = {'admission_to_append_mean_ms': stages['mean_admission_to_append_ms'],
                    'stages_ms': {s['stage']: s['mean_ms'] for s in stages['stages']}}
        prior = old[case]
        before = {'population': prior['population'], 'window_completion_tps': prior['in_window_completed_tps'],
                  'window_written_bytes': prior['window_written_bytes'],
                  'admission_to_append_mean_ms': prior['stages']['admitted_to_append_mean_ms'],
                  'stages_ms': {s['stage']: s['mean_ms'] for s in prior['stages']['components']}}
        after = {'population': population, 'window_completion_tps': cohort['window']['unique_completion_tps'],
                 'window_written_bytes': result['cost']['written_bytes'], **boundary}
        current_receipts = {'sources':[source(run_dir/'manifest.json'), source(trial/'cohorts/index.json'),
                                        source(trial/'receipts/index.json'), source(directory/(case+'.launch.json'))],
                            'cohort_authenticated': True, 'finite_receipts_authenticated': True,
                            'quiescence_verified': all(s['quiesced'] for s in snapshots.values()),
                            'drain_complete': result['drain_complete'], 'clean_replica_exits': len(result['children']),
                            'correct_replicas': result['agreement']['correct_replicas'],
                            'common_executed_prefix': result['agreement']['common_prefix_count'],
                            'trace_coverage': stages['covered']}
        row = {'case': case,'previous': before, 'updated': after, 'updated_evidence': current_receipts}
        if case == 'missing-data':
            row['updated_fault_evidence'] = missing_evidence(trial, result, snapshots)
        if case == 'silent-first-leader':
            assert result['fault']['kind'] == 'native_protocol_silence_from_first_round' and result['agreement']['correct_replicas'] == [1,2,3]
            assert result['fault']['transport_acknowledgments_active'] and snapshots['0']['processed_messages'] == 0
            row['updated_fault_evidence'] = {'kind': result['fault']['kind'],'replica': result['fault']['replica'],
                                            'transport_acknowledgments_active': True, 'silent_replica_processed_messages': 0,
                                            'last_round_delivered_by_correct_replica': result['fault']['honest_last_delivered']}
        rows.append(row)
    phase, joined = delugi_trial(directory/'delugi-healthy/trial')
    original_phase = read(REPORTS/'processes-phase.json')['delugi']
    checks = {'previous': {
        'first_local_proposal_ms': original_phase['stages']['admit_to_first_local']['mean_ms'],
        'batch_seal_to_first_local_proposal_ms': original_phase['stages']['seal_to_first_local']['mean_ms'],
        'insufficient_observation_support_shift_ms': original_phase['stages']['fixed_schedule_insufficient_observations_shift']['mean_ms'],
        'requests': original_phase['validation']['covered']},
        'updated': {'first_local_proposal_ms': fmean(row['admit_to_first_local_us'] for row in joined)/1000,
                    'batch_seal_to_first_local_proposal_ms': fmean(row['seal_to_first_local_us'] for row in joined)/1000,
                    'insufficient_observation_support_shift_ms': fmean(row['fixed_schedule_insufficient_observations_shift_us'] for row in joined)/1000,
                    'requests': len(joined)}}
    assert phase['instrumented'] and len(joined) == phase['validation']['covered'] == 3000
    command_stats = build['command']
    report = {'previous_revision': '74ce311fccba514b68bac2c864968449c05b9550','updated_revision': PIN,
              'previous_results': source(REPORTS/'processes.json'), 'updated_receipt': source(receipt),
              'updated_binary_sha256': digest(binary), 'build_profile': build['profile'],
              'build_resource_use': {k: command_stats[k] for k in ('elapsed_seconds','peak_owned_group_rss_bytes','peak_target_allocated_bytes')},
              'workload': {'hosts': 1,'replicas': 4,'measure_seconds': 30,'drain_seconds': 15,
                           'honest_offered_tps': 100,'useful_bytes': 1,'Delta_ms': 1000,'added_delay_ms': 0,
                           'storage_profile':'shared-rocksdb-written-v1','report_schedule':'pipeline','replicates_per_case_and_revision':1},
              'endpoint_contract': {'latency_start': 'origin-local transaction admission',
                                    'latency_end': 'origin-local application append',
                                    'execution_midpoint': 'origin-local full validation of the specific proposal whose round releases the batch',
                                    'first_proposal_midpoint': 'first origin-local acceptance of a containing proposal',
                                    'window_throughput': 'unique origin-local completions during the 30 s input window divided by 30 s',
                                    'completion_population': 'intended arrivals during input, followed through drain'},
              'interpretation': 'One local run per case and revision measures that execution. The change in healthy mean does not establish a revision speedup or a WAN effect.',
              'healthy_proposal_journals': checks, 'deterministic_fork_tests': fork_evidence(directory), 'rows': rows}
    output.write_text(json.dumps(report,indent=2)+'\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('print','run','reduce'))
    parser.add_argument('--directory', type=Path, default=ROOT/'results/local/carbon-updated-20261201')
    parser.add_argument('--output', type=Path, default=REPORTS/'updated-processes.json')
    args=parser.parse_args()
    directory=args.directory.resolve()
    if args.action=='print':
        for case in CASES:
            print(shlex.join(command(directory,case)))
    elif args.action=='run':
        run(directory)
    else:
        reduce(directory,args.output)


if __name__ == '__main__':
    main()

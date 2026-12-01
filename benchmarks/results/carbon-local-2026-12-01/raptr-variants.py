"""Run pinned Raptr's proof and optimistic paths, then inspect signed local traces."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'scripts'))
from raptr_latency_decomposition import batch_key
from run_raptr_shared_local import file_record

POLICIES = ('native', 'without_author_exclusion', 'proofs_only')
FAULTS = ('healthy', 'rotation')
CREATORS = (0, 1)
SCHEDULE = dict(creators=CREATORS, first_round=1, last_round=100000, rounds_per_turn=1)
OPTIONS = {'latency_trace': {'max_events': 500000}}


def run(args):
    for policy in args.policies:
        for fault in args.faults:
            config = ['--batch-policy', policy]
            if args.source_root:
                config += ['--source-root', args.source_root]
            if fault == 'rotation':
                config += ['--rotating-omission', json.dumps(SCHEDULE)]
            subprocess.run([sys.executable, ROOT/'scripts/run_raptr_sustained.py', '--binary', args.binary,
                            '--build-receipt', args.receipt, '--output', args.directory/f'{policy}-{fault}',
                            '--nodes', '10', '--rate', '100', '--duration-ms', '15000', '--drain-ms', '6000',
                            '--useful-bytes', '1', '--delta-ms', '1000', '--node-options-json', json.dumps(OPTIONS),
                            *config], cwd=ROOT, check=True)


def digest(path):
    return file_record(path)['sha256']


def cell(directory, policy, fault):
    manifest = json.loads((directory/'manifest.json').read_text())
    config = json.loads((directory/'config.json').read_text())
    evidence = manifest['authentication']
    assert manifest['status'] == 'completed' and evidence['verified'] and evidence['native_output_overlapping_prefixes_agree']
    verified = {item['signer']:item for item in evidence['replicas'] if item['verified']}
    assert config.get('batch_policy','native') == policy
    assert config.get('rotating_omission') == (dict(SCHEDULE, creators=list(CREATORS)) if fault == 'rotation' else None)
    assert manifest['configuration_sha256'] == digest(directory/'config.json')
    nodes = len(config['addresses'])
    assert set(verified) == set(range(nodes))
    honest = set(range(nodes)) - set(CREATORS)
    committee = json.loads((directory/'private-keys/committee.json').read_text())
    authors = {v['author']: v['id'] for v in committee['members']}
    origins = manifest['reduction']['cohort']['origins']
    in_window = sum(row['window_completion_count'] for row in origins if row['origin'] in honest)
    duration = config['measurement_duration_ms'] / 1000
    selected = {}; emitted = {}; applied = {}; restricted = {}; first_commits = {}; initial_receivers = defaultdict(set)
    available = set(); prefix_votes = Counter(); trace_files = {}; native_info_txns = {}
    first_appends = {}; written_categories = Counter(); targets = {}; profile_count = 0
    for i in range(nodes):
        base = directory/'replicas'/f'node-{i}'
        path = base/'latency-trace.json'
        trace_files[str(i)] = digest(path)
        assert digest(base/'final.json') == verified[i]['receipt_sha256']
        body = json.loads((base/'final.json').read_text())['body']
        assert body['id'] == i and body['run_id'] == config['run_id']
        assert body['configuration_sha256'] == manifest['configuration_sha256']
        receipt = body['files']
        profile = json.loads((base/'effective-profile.json').read_text())
        if 'batch_policy' in profile or 'rotating_omission' in profile:
            assert profile['batch_policy'] == policy and profile['rotating_omission'] == config.get('rotating_omission')
            profile_count += 1
        for sample, factor in (('before',-1),('after',1)):
            for peer in body['traffic_windows'][sample]['counters']['peers'].values():
                for category, amount in peer['written_categories'].items():
                    written_categories[category] += factor * amount
        for name in ('latency-trace.json','effective-profile.json','output.jsonl'):
            bound = next(item for item in receipt if item['name'] == name)
            assert bound['sha256'] == digest(base/name)
        report = json.loads(path.read_text())
        assert report['dropped'] == 0 and report['replica'] == i
        for e in report['events']:
            kind = e['event']; r = e.get('round')
            if kind == 'proposal_payload_selected':
                assert i == r % nodes and r not in selected
                selected[r] = (e['proof_count'], [batch_key(b) for b in e['batches']])
            elif kind == 'proposal_emitted':
                assert i == r % nodes and r not in emitted
                emitted[r] = e['digest']
            elif kind == 'proposal_pull_started':
                assert r not in applied
                applied[r] = e['excluded_authors']
            elif kind == 'restricted_broadcast':
                k = batch_key(e['batch'])
                assert k not in restricted and (e['round'], i) not in restricted.values()
                assert e['recipients'] == list(dict.fromkeys([i, (r + 1) % nodes]))
                assert len(e['recipients']) < (nodes - 1) // 3 + 1
                assert authors[k[1]] == i == CREATORS[(r - SCHEDULE['first_round']) % len(CREATORS)]
                restricted[k] = (r,i)
                targets[k] = set(e['recipients'])
            elif kind == 'availability_quorum':
                available.add(batch_key(e['batch']))
            elif kind == 'batch_received':
                initial_receivers[batch_key(e['batch'])].add(i)
            elif kind == 'qc_vote_sent':
                prefix_votes[e['prefix']] += 1
            elif kind == 'committed' and i == min(honest) and e['include_proofs']:
                assert r not in first_commits
                first_commits[r] = (e['to_prefix'],e['digest'],e['at_us'])
        with (base/'output.jsonl').open() as f:
            for line in f:
                entry = json.loads(line)
                for batch in entry['batches']:
                    key = batch_key(batch['key'])
                    ids = [tx['request_id'] for tx in batch['transactions'] if tx['eligible'] and tx['origin'] in honest]
                    if i == min(honest):
                        for request in ids:
                            first_appends.setdefault(request,entry['append_us'])
                    if key in native_info_txns:
                        assert native_info_txns[key] == ids
                    else:
                        native_info_txns[key] = ids
    assert set(selected) <= set(applied)
    assert {c for _, c in restricted.values()} == (set(CREATORS) if fault == 'rotation' else set())
    assert all(initial_receivers[k] <= holders for k, holders in targets.items())
    restricted_rounds = Counter(); committed_proof = set(); committed_opt = set(); truncated_honest = set()
    opt_inclusions = 0; proof_inclusions = 0; first_boundary_by_poison = Counter(); later_requests = set()
    for round_id, (proofs, batches) in selected.items():
        opt = batches[proofs:]; proof_inclusions += proofs; opt_inclusions += len(opt)
        if policy == 'proofs_only':
            assert len(applied[round_id]) == nodes and not opt
        elif policy == 'without_author_exclusion':
            assert not applied[round_id]
        first = first_commits.get(round_id)
        prefix = first[0] if first else None
        if first:
            assert first[1] == emitted[round_id]
        subblocks = [opt[i*(len(opt)//8)+min(i,len(opt)%8):(i+1)*(len(opt)//8)+min(i+1,len(opt)%8)] for i in range(8)]
        poison = next((i for i, sb in enumerate(subblocks) if any(k in restricted for k in sb)), None)
        if poison is not None:
            restricted_rounds['proposed_with_restricted_batch'] += 1
            if prefix is not None:
                first_boundary_by_poison[f'first_missing_candidate_{poison}_first_committed_{prefix}'] += 1
                if prefix < 8:
                    restricted_rounds['proposed_with_restricted_batch_and_partial_first_commit'] += 1
        if prefix is not None:
            committed_proof.update(batches[:proofs])
            for index, group in enumerate(subblocks):
                if index < prefix:
                    committed_opt.update(group)
                elif poison is not None and index >= poison:
                    for b in group:
                        if authors[b[1]] in honest:
                            truncated_honest.add(b)
                            later_requests.update(request for request in native_info_txns.get(b, ())
                                                  if first_appends.get(request,0) > first[2])
    frozen = manifest['reduction']['traffic']; written = sum(x['measurement']['written_bytes'] for x in frozen.values())
    assert written_categories['total_written_bytes'] == written
    assert sum(v for k,v in written_categories.items() if k != 'total_written_bytes') == written
    return {'signature_verified_replicas': evidence['verified_signers'], 'native_output_prefix_agreement': True,
        'binary_sha256':manifest['artifact']['binary']['sha256'] if 'binary' in manifest['artifact'] else digest(directory/'artifact/raptr-shared-node'),
        'manifest_sha256':digest(directory/'manifest.json'), 'config_sha256':manifest['configuration_sha256'],
        'trace_sha256':trace_files,'n':nodes, 'duration_s':duration,'drain_ms':config['drain_ms'], 'rate_tx_s':config['sustained_workload']['total_honest_input_tps'],
        'measured_honest_origins':sorted(honest),'honest_planned':sum(x['scheduled'] for x in origins if x['origin'] in honest),
        'honest_admitted':sum(x['admitted'] for x in origins if x['origin'] in honest),
        'honest_completed_after_drain':sum(x['completed'] for x in origins if x['origin'] in honest),
        'honest_unique_in_window':in_window,'honest_in_window_tps':in_window/duration,
        'all_origins_completed_after_drain':sum(x['completed'] for x in origins),'all_origin_window_tcp_written_bytes':written,
        'measurement_tcp_bytes_by_category':dict(written_categories),
        'aligned_traffic_windows':sum(bool(x['window_aligned']) for x in frozen.values()),
        'signed_profiles_with_policy_fields':profile_count,
        'maximum_traffic_boundary_lateness_ms':max(
            x['sample_offsets'][phase]['endpoint_lateness_us']/1000
            for x in frozen.values() for phase in ('before','after')),
        'selected_proposals':len(selected),'with_author_exclusion':sum(bool(mask) for mask in applied.values()),
        'restricted_batches_by_creator':dict(Counter(c for _,c in restricted.values())),
        'distinct_restricted_batches_proposed':len({b for _,bs in selected.values() for b in bs if b in restricted}),
        'restricted_initial_reception_histogram':dict(Counter(len(initial_receivers[b]) for b in restricted)),
        'restricted_batches_missing_intended_receipt':sum(initial_receivers[k] != holders for k, holders in targets.items()),
        'restricted_forming_native_store_proof':len(restricted.keys() & available),
        'unique_native_store_certificates_observed':len(available),'certificate_and_optimistic_batch_occurrences':[proof_inclusions,opt_inclusions],
        'unique_initial_commit_proof_batches':len(committed_proof),'unique_initial_commit_optimistic_batches':len(committed_opt),
        'first_commit_outcomes_with_poison':dict(restricted_rounds),'poison_position_and_committed_prefix':dict(first_boundary_by_poison),
        'unique_honest_batches_behind_poison_omitted_from_initial_commit':len(truncated_honest),
        'distinct_honest_requests_first_appended_at_replica_2_after_truncation':len(later_requests),
        'qc_votes_by_prefix':dict(prefix_votes)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('run','reduce')); parser.add_argument('directory',type=Path)
    parser.add_argument('--binary',type=Path);parser.add_argument('--receipt',type=Path);parser.add_argument('--output',type=Path)
    parser.add_argument('--source-root',type=Path)
    parser.add_argument('--policies',nargs='+',choices=POLICIES,default=POLICIES)
    parser.add_argument('--faults',nargs='+',choices=FAULTS,default=FAULTS)
    args=parser.parse_args()
    if args.action=='run':
        if not args.binary or not args.receipt:parser.error('run requires --binary and --receipt')
        run(args)
    else:
        results={f'{p}-{f}':cell(args.directory/f'{p}-{f}',p,f) for p in args.policies for f in args.faults}
        s=json.dumps(results,indent=2,sort_keys=True)+'\n'
        if args.output: args.output.write_text(s)
        else: print(s,end='')


if __name__=='__main__':
    main()

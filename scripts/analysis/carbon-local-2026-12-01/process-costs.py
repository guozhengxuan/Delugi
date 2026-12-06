"""Reconcile the matched 4-replica local trials with native output/CPU evidence."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path

def read(path):
    return json.loads(path.read_bytes())

def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def require(test, message):
    if not test:
        raise ValueError(message)

def cohort(m):
    require(m['scheduled'] == m['admitted'] == m['completed'] == 3000, 'incomplete cohort')
    return {'requests': m['completed'], 'in_window_requests': m['window']['completion_count'],
            'in_window_tps': m['window']['unique_completion_tps'],
            'origin_latency_p50_ms': m['admission_to_output']['p50']['value_ms'],
            'origin_latency_p99_ms': m['admission_to_output']['p99']['value_ms']}

def autobahn(root):
    m = read(root/'manifest.json')
    require(m['status'] == 'completed' and m['agreement']['replicas_agree_on_common_prefix'],
            'native output failed')
    observations = []
    for node in range(4):
        by_id, required_parents, by_batch = {}, {}, {}
        with (root/f'observer-{node}/primary/slots.jsonl').open() as slots:
            for line in slots:
                e = json.loads(line)
                if e['event'] != 'header':
                    continue
                if e['height'] > 1:
                    required_parents[e['parent_id']] = (e['author'], e['height']-1)
                require(e['header_id'] not in by_id, 'duplicate native lane header')
                by_id[e['header_id']] = (e['author'], e['height'])
                for batch in e['batches']:
                    by_batch.setdefault(batch, e['header_id'])
        require(all(by_id.get(k) == v for k, v in required_parents.items()), 'broken native lane')
        outputs = read(root/f'ledger-{node}.json')['outputs']
        batches = {e['exact_batch_id'] for e in outputs}
        useful_headers = {by_batch[b] for b in batches}
        require(len(outputs) == 3000 and useful_headers <= required_parents.keys(), 'missing certified payload header')
        observations.append((batches, useful_headers))
    require(all(pair == observations[0] for pair in observations), 'native healthy replica disagreement')
    batches, headers = observations[0]
    return {**cohort(m['cohort']), 'manifest_sha256':digest(root/'manifest.json'),
            'useful_native_worker_batches': len(batches), 'distinct_lane_headers_covering_output': len(headers),
            'minimum_signatures_in_lane_certificates_for_these_headers': 2*len(headers),
            'measurement_written_bytes':m['traffic_ledger']['measurement_written_bytes'],
            'native_thread_cpu_measurement':m['crypto_cpu_ledger']['measurement']}

def delugi(root):
    result = read(root/'trial/result.json')
    require(result['status'] == 'passed' and result['agreement']['replicas_agree_on_common_prefix'],
            'Delugi output failed')
    require(result['cohort_authentication']['verified'] and result['observer_receipt_authentication']['verified'],
            'unsigned Delugi workload or output')
    row = {**cohort(result['cohort']), 'result_sha256': digest(root/'trial/result.json'),
           'case': result['fault']['kind'], 'agreement_prefix_requests':result['agreement']['common_prefix_count']}
    if row['case'] == 'semantic_outgoing_omission':
        fault = result['fault']
        omitted = result['fault_accounting'][str(fault['replica'])]
        row['fault'] = {'replica': fault['replica'], 'targets': fault['peers'],
                        'authored_fixture_transactions': fault['authored_transaction_count'],
                        'omitted_messages_by_kind': {kind: cost['messages'] for kind, cost in omitted.items()}}
        require(fault['efficacy'] == 'effective_logical_omission' and
                omitted['BATCH']['messages'] == 3 and row['agreement_prefix_requests'] == 3192,
                'missing omitted fixture or output')
        return row
    if row['case'] == 'native_protocol_silence_from_first_round':
        row['fault'] = {'replica': result['fault']['replica'],
                        'honest_last_delivered': result['fault']['honest_last_delivered']}
        require(len(row['fault']['honest_last_delivered']) == 3, 'missing honest delivery record')
        return row
    require(row['case'] == 'none', 'unrecognized Delugi workload')
    snapshots = read(root/'trial/snapshots.json')
    cpu = defaultdict(Counter)
    for s in snapshots.values():
        lo, hi = [s[k]['operation_costs'] for k in ('measurement_start','measurement_end')]
        require(lo['enabled'] and hi['enabled'], 'missing metering interval')
        for key, v in hi['operations'].items():
            before = lo['operations'][key]
            for f in ('calls','thread_cpu_samples','thread_cpu_ns'):
                require(v[f] >= before[f], 'regressing CPU ledger')
                cpu[key][f] += v[f]-before[f]
    batches, signers, reports = [], defaultdict(set), Counter()
    for node in range(4):
        doc = read(root/f'trial/causal-traces/replica-{node}.json')
        require(doc['dropped'] == 0, 'incomplete Delugi journal')
        output = {}
        for e in doc['events']:
            r, d = e['round'],e['detail']
            if e['event'] == 'batch_materialized':
                batch = bytes(d['exact_batch_id']).hex()
                require(batch not in output, 'duplicate exact output')
                output[batch] = r
            elif e['event'] == 'observation_fixed':
                require(node not in signers[r], 'duplicate observation signature')
                signers[r].add(node)
            elif e['event'] == 'dissemination_outbox' and d['kind'] == 'REPORT':
                reports[r] += 1
        batches.append(output)
    require(all(m == batches[0] for m in batches), 'Delugi healthy replica disagreement')
    rounds = set(batches[0].values())
    require(all(reports[r] == 1 and len(signers[r]) == 4 for r in rounds), 'incomplete productive opportunity')
    row.update(output_batches=len(batches[0]), distinct_opportunities_releasing_output=len(rounds),
               report_signatures_for_releasing_rounds=len(rounds),obs_signatures_for_releasing_rounds=4*len(rounds),
               measurement_written_bytes=sum(v['written_bytes'] for v in result['cost_by_written_category'].values()),
               measurement_written_bytes_by_category={k:v['written_bytes'] for k,v in result['cost_by_written_category'].items()},
               native_thread_cpu_measurement=dict(cpu))
    return row

if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('delugi','autobahn','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    result={'autobahn':autobahn(args.autobahn),'delugi':{case:delugi(args.delugi/case)
            for case in ('healthy','missing-data','silent-first-leader')}}
    args.output.write_text(json.dumps(result,indent=2)+'\n')

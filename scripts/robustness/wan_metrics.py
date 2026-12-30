"""Reduce verified WAN trials to origin-local timing series and evidence.

Each worker starts its own clock. Align plots by *elapsed* time. Never use
wall-clock ordering between machines to infer whether a vote was available.
"""
from __future__ import annotations
from array import array
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import io
import json
from pathlib import Path

from robustness.wan_publication import file_hash

SECOND = 1_000_000


def delugi_origins(output, result):
    from cohort_store import ShardedArchive
    archive = ShardedArchive(output/'trial'/'cohorts'/'index.json')
    auth = result['cohort_authentication']
    if (auth.get('verified') is not True or archive.index_sha256 != auth['index_sha256']
            or archive.index_sha256 != result['cohort_ledger']['sha256']):
        raise ValueError('unverified Delugi origin archive')
    for member, ledger in sorted(archive.ledgers.items()):
        epoch = ledger['window_start_us']
        for row in archive.rows(member, 'requests'):
            if row['origin'] != member:
                raise ValueError('wrong Delugi origin')
            a, b = row.get('admitted_us'), row.get('materialized_us')
            yield member, None if a is None else a-epoch, None if b is None else b-epoch


def raptr_origins(output, result):
    from run_raptr_sustained import journal
    for member in result['correct_replicas']:
        base = output/'replicas'/f'node-{member}'
        final, requests = base/'final.json', base/'requests.jsonl'
        for path in (final, requests):
            if file_hash(path) != result['evidence'][str(path)]['sha256']:
                raise ValueError('Raptr origin evidence changed')
        body = json.loads(final.read_bytes())['body']
        if body['id'] != member or body['status'] != 'completed':
            raise ValueError('wrong Raptr origin')
        epoch = body['epoch_us']
        for row in journal(requests, max_line=16384):
            a, b = row['admitted_us'], row['first_materialized_us']
            yield member, None if a is None else a-epoch, None if b is None else b-epoch


def _bins(folder, rows, resolved):
    e = resolved['effective']
    plan = e['publication_test']
    seconds = e['duration']['measure_s']
    deadline = (seconds + e['duration']['drain_s']) * SECOND
    counts = [0]*resolved['nodes']
    admitted, finished = Counter(), Counter()
    latencies = defaultdict(lambda: array('Q'))
    total_admitted = total_completed = 0
    # Keep one compact archive with the full denominator, including all misses.
    with (folder/'origins.csv.gz').open('xb') as file, gzip.GzipFile(
            fileobj=file, mode='wb', compresslevel=3, mtime=0) as out, io.TextIOWrapper(
            out, encoding='ascii', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(('origin','admitted_us','materialized_us'))
        for i,a,b in rows:
            if (type(i) is not int or not 0 <= i < len(counts)
                    or a is not None and (type(a) is not int or a < 0)
                    or b is not None and (type(b) is not int or a is None or b < a)):
                raise ValueError('invalid origin timing evidence')
            counts[i] += 1
            if b is not None and b >= deadline:
                b = None
            writer.writerow((i,a,b))
            if a is None:
                continue
            total_admitted += 1
            total_completed += int(b is not None)
            key = ('sender' if i == plan['sender'] else 'others', a//SECOND)
            admitted[key] += 1
            if b is not None:
                finished[key[0], b//SECOND] += 1
                latencies[key].append(b-a)
    if counts != resolved['allocation']['counts']:
        raise ValueError('origin journal differs from planned population')
    # Keep completion-time throughput and admission-time latency separate.
    with (folder/'windows.csv').open('x',newline='') as f:
        w = csv.writer(f)
        w.writerow(('elapsed_s','origins','admitted','output_tx','completed_admissions',
                    'unfinished_admissions','p50_completed_ms','p95_completed_ms'))
        for second in range(seconds+e['duration']['drain_s']):
            for group in ('sender','others','all'):
                who = ('sender','others') if group=='all' else (group,)
                keys = [(x,second) for x in who]
                values = sorted(v for k in keys for v in latencies[k])
                population = sum(admitted[k] for k in keys)
                quantiles = [values[(len(values)*p-1)//100]/1000 if values else None for p in (50,95)]
                w.writerow((second,group,population,sum(finished[k] for k in keys),
                            len(values),population-len(values),*quantiles))
    return dict(planned=sum(counts), admitted=total_admitted, completed=total_completed,
                unfinished=sum(counts)-total_completed)


def _binding(resolved, result):
    record = dict(protocol=resolved['protocol'], effective=resolved['effective'],
                  allocation=resolved['allocation'], evidence=result['publication_evidence'])
    return hashlib.sha256(json.dumps(record, sort_keys=True, allow_nan=False).encode()).hexdigest()


def export(output, resolved, result):
    from robustness.wan_mysticeti import mysticeti_origins
    protocol = resolved['protocol']
    folder = Path(output)/'publication-metrics'
    folder.mkdir(mode=0o700)
    iterator = {'delugi': delugi_origins, 'raptr': raptr_origins, 'mysticeti-c': mysticeti_origins}[protocol]
    totals = _bins(folder, iterator(Path(output),result), resolved)
    if resolved['effective']['publication_test']['kind'] == 'delay':
        from robustness.wan_delay import describe
        diagnostics = describe(Path(output), resolved, result)
        (folder/'target.json').write_text(json.dumps(diagnostics,sort_keys=True,indent=2)+'\n')
    return dict(format='wan-publication-metrics-v1', binding=_binding(resolved,result),
                endpoint='local admission to first eligible local origin output',
                clock='own load epoch, one-second windows', **totals,
                files={p.name:file_hash(p) for p in sorted(folder.iterdir())})


def verify(output, resolved, result):
    receipt = result['publication_metrics']
    files = {'origins.csv.gz','windows.csv'}
    if resolved['effective']['publication_test']['kind'] == 'delay':
        files.add('target.json')
    folder = Path(output)/'publication-metrics'
    if (folder.is_symlink() or receipt['format'] != 'wan-publication-metrics-v1'
            or receipt['binding'] != _binding(resolved,result)
            or receipt['planned'] != resolved['allocation']['total_requests']
            or not 0 <= receipt['completed'] <= receipt['admitted'] <= receipt['planned']
            or receipt['unfinished'] != receipt['planned']-receipt['completed']
            or {p.name for p in folder.iterdir()} != files
            or receipt['files'] != {name:file_hash(folder/name) for name in files}):
        raise ValueError('publication metrics differ from completed trial')

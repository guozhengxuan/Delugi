"""Freeze, transfer and locally authenticate sustained Delugi and Raptr evidence."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import re
import subprocess
import sys
import time

import deployment_prepare as prep
import native_capture
import evidence_dedup


def _metadata(protocol, nonce, i):
    if (protocol not in ('delugi', 'raptr') or not re.fullmatch('[a-f0-9]{32}', nonce)
            or type(i) is not int or not 0 <= i < 50):
        raise ValueError('invalid capture identity')
    return dict(protocol=protocol, nonce=nonce, replica=i)


def send(request, stream):
    """On a guest, allow only this member's frozen public evidence."""
    import common_cloud_worker as worker
    import failure_logs
    p, nonce, i = (request[k] for k in ('protocol', 'nonce', 'replica'))
    metadata = _metadata(p, nonce, i)
    if p == 'raptr':
        root = worker.root_for(nonce)
        saved = worker.read(root/'request.json')
        summary = worker.read(root/'resource-summary.json')
        if (saved['protocol'] != p or saved['replica'] != i or saved['nonce'] != nonce
                or saved['evaluation_profile'] != worker.COMPACT
                or summary.get('status') != 'completed' or not summary.get('cleanup_confirmed')
                or not failure_logs.stopped(summary, nonce) or summary['exit_code'] != 0
                or worker.digest(Path(saved['artifact'])/'node') != saved['binary_sha256']):
            raise ValueError('unconfirmed Raptr evidence source')
        config = worker.read(root/'config.json')
        files = ['workload-manifest.json', 'planned.jsonl', 'requests.jsonl', 'output.jsonl',
                 'effective-profile.json', 'final.json']
        if config.get('latency_trace') is not None:
            files.append('latency-trace.json')
        names = ['config.json'] + [f'replicas/node-{i}/{name}' for name in files]
    else:
        root = Path('/tmp/delugi-evaluation-' + nonce)
        if root.is_symlink():
            raise ValueError('linked trial directory')
        config = worker.read(root/'config.json')
        if 'publication_schedule_sha256' in request:
            from robustness import wan_publication
            saved = worker.read(root/'run.json')
            state = worker.read(root/'process.json')
            expected = request['publication_schedule_sha256']
            if (saved['nonce'] != nonce or state['nonce'] != nonce or state['exit_code'] != 0
                    or saved['arguments'] != ['--config', str(root/'config.json'), '--id', str(i)]
                    or saved['publication_schedule_sha256'] != expected
                    or worker.digest(root/'publication/schedule.txt') != expected):
                raise ValueError('unconfirmed publication source')
            metadata['publication_schedule_sha256'] = expected
            names = ['schedule.txt', *wan_publication.names(i)]
            if not evidence_dedup.send(request, root/'publication', names, stream, metadata, p, i):
                native_capture.send(root/'publication', names, stream, metadata)
            return
        names = ['config.json', 'local-cohorts/index.json']
        names.extend(str(path.relative_to(root)) for path in sorted(
            (root/f'local-cohorts/replica-{i}').glob('*')) if re.fullmatch(
                r'(requests|outputs|batches)(?:-[0-9]+\.json|\.index\.jsonl)', path.name))
        if config.get('causal_trace'):
            names.append('local-trace.jsonl')
    if not evidence_dedup.send(request, root, names, stream, metadata, p, i):
        native_capture.send(root, names, stream, metadata)


def download_job(host, connection, protocol, nonce, timeout):
    i = host['replica']
    command = [connection.python(), '-B', host['artifact']['directory']+'/source/scripts/common_capture.py']
    return connection, command, _metadata(protocol, nonce, i), max(timeout, 900)


def freeze_delugi(controller, window, snapshots, origins, **settings):
    counts = {i:snapshots[i]['executed_count'] for i in origins}
    replies = []
    for n in sorted(set(counts.values())):
        peers = [i for i in origins if counts[i] >= n]
        if len(peers) > 1:
            replies.append(controller.many(peers, 'prefix', count=n))
    replies.append(controller.many(origins, 'prefix', count=min(counts.values())))
    return dict(window=window, snapshots=snapshots, prefixes=replies, settings=settings)


class _Prefixes:
    """Feed frozen control replies to the same overlap checks as a live run."""
    def __init__(self, values):
        self.groups = iter(values)

    def many(self, ids, kind, **fields):
        replies = next(self.groups)
        if sorted(r['replica'] for r in replies) != sorted(ids):
            raise ValueError('substituted frozen prefix replies')
        return replies

    def done(self):
        if next(self.groups, None) is not None:
            raise ValueError('unexpected frozen prefix replies')


@contextmanager
def _committee(output, result, config):
    """Rust reads the public committee at the exact path in the signed config."""
    import common_cloud_worker as worker
    root = worker.root_for(result['nonce'])
    public = output/'public'/'committee.json'
    if (public.resolve() != public or prep.sha(public) != result['committee_sha256']
            or config['key_directory'] != str(root/'keys') or config['run_id'] != result['nonce']*2):
        raise ValueError('Raptr public committee differs from the original ceremony')
    root.mkdir(mode=0o700, exist_ok=False)
    try:
        keys = root/'keys'
        keys.mkdir(mode=0o700)
        try:
            target = keys/'committee.json'
            with target.open('xb') as f:
                f.write(public.read_bytes())
            try:
                yield
            finally:
                target.unlink()
        finally:
            keys.rmdir()
    finally:
        root.rmdir()


def _members(output, result, p, replay):
    transfers = result['transfers']
    def run(i):
        metadata = _metadata(p, result['nonce'], i)
        with native_capture.extracted(output, i, transfers[str(i)], metadata, archive) as (root, _):
            return replay(root, i)
    # At most two expanded journals and native verifier processes at once.
    ids = range(len(transfers))
    with evidence_dedup.replay(output, transfers) as archive, ThreadPoolExecutor(max_workers=2) as pool:
        return dict(zip(ids, pool.map(run, ids), strict=True))


def _raptr(output, result, binary):
    import common_sustained_remote as common
    import evidence_progress
    import replica_evidence
    from raptr_latency_decomposition import analyze
    config_file = output/'config.json'
    config_hash = result['configuration_sha256']
    if config_file.is_symlink() or prep.sha(config_file) != config_hash:
        raise ValueError('changed Raptr signed configuration')
    config = json.loads(config_file.read_bytes())
    correct = result['correct_replicas']
    if correct != list(range(len(config['addresses']))) or len(correct) != len(result['transfers']):
        raise ValueError('incomplete Raptr committee')
    warmup = result['warmup_us']
    deadline = evidence_progress.evidence_timeout_s(evidence_progress.population(config))
    def replay(root, i):
        try:
            if prep.sha(root/'config.json') != config_hash:
                raise ValueError('substituted Raptr configuration')
            final = root/'replicas'/f'node-{i}'/'final.json'
            started = time.monotonic()
            native = subprocess.run([str(binary), '--protocol', 'raptr', '--config', str(config_file),
                '--verify-workload-ledger', str(final)], capture_output=True, check=True, timeout=deadline)
            value = json.loads(native.stdout)
            if value.get('verified') is not True or value['signer'] != i:
                raise ValueError('invalid native certificate')
            authenticated = time.monotonic()
            if config.get('latency_trace') is not None:
                stages = analyze(config_file, root/'replicas', [i], authentication={i:value}, warmup_us=warmup)
                value['origin_stages'] = stages['origin_stages'][0]
            traced = time.monotonic()
            value['local_summary'] = replica_evidence.raptr_report(root, i, value, config, warmup_us=warmup)
            value['replay_seconds'] = dict(native=authenticated-started, trace=traced-authenticated,
                                          summary=time.monotonic()-traced)
            return value
        except Exception as error:
            result.setdefault('verification_failures', []).append(common._raptr_verification_failure(i, error))
            raise

    with _committee(output, result, config):
        auth = _members(output, result, 'raptr', replay)
    common.finish_raptr(result, auth, config, config_hash, correct, warmup)


def _delugi(output, result, binary):
    import run_sustained as runner
    import delugi_origin
    import observer_receipts
    data = result.pop('pending_replay')
    directory = output/'trial'
    path = directory/'config.json'
    if path.resolve() != path or prep.sha(path) != data['config_sha256']:
        raise ValueError('changed Delugi configuration')
    config = json.loads(path.read_bytes())
    n = len(config['addresses'])
    ids = list(range(n))
    def indexed(rows):
        if set(rows) != set(map(str, ids)):
            raise ValueError('missing Delugi observer')
        return {int(k):v for k, v in rows.items()}
    snapshots, window = indexed(data['snapshots']), indexed(data['window'])
    result['shards'] = indexed(result['shards'])
    settings = data['settings']
    rate, size, warmup, batch = (settings[k] for k in ('total_rate','transaction_size','warmup_seconds','batch_ms'))
    runner._window(result, window, ids, rate, size, warmup, batch, n, result['protocol_bound_ms'])
    prefixes = _Prefixes(data['prefixes'])
    runner._frozen(result, prefixes, config, snapshots, ids, rate, size, warmup, batch,
        settings['storage_profile'], settings['proposal_compression'], settings['compact_vote'],
        settings['vote_profile'], None, [], False, n)
    prefixes.done()
    receipt = data['receipt_archive']
    index_path = directory/'receipts'/'index.json'
    if (index_path.resolve() != index_path or prep.sha(index_path) != receipt['sha256']
            or receipt['path'] != str(index_path)):
        raise ValueError('changed Delugi receipt archive')
    index = json.loads(index_path.read_bytes())
    replies = _Prefixes(receipt.pop('prefix_replies'))
    receipt['agreement'] = observer_receipts.prefix_agreement(replies, index, ids)
    replies.done()
    runner._receipts(result, directory, binary, path, ids, True, 'full', receipt, index, result['final_tcp'])
    def replay(root, i):
        if prep.sha(root/'config.json') != prep.sha(directory/f'remote-config-{i}.json'):
            raise ValueError('Delugi replica configuration changed')
        return delugi_origin.verify_shard(root/'config.json', binary, i)
    shards = _members(output, result, 'delugi', replay)
    mean = delugi_origin.finish_shards(result, config, shards)
    runner._report(result, snapshots, ids, rate, size, config['sustained']['useful_bytes'],
                   result['deadline_ms'], True, 'full', mean, result['final_tcp'], None, [], settings['measure_costs'])


def verify_captured(output, result, protocol, binding):
    from run_network import verify_shared_delugi_build, STORAGE_PROFILES
    binary = Path(binding['binary'])
    verify_shared_delugi_build(binary, Path(binding['build_receipt']), STORAGE_PROFILES[1])
    if result.get('status') != 'captured' or protocol not in ('raptr', 'delugi'):
        raise ValueError('expected captured common evidence')
    (_raptr if protocol == 'raptr' else _delugi)(Path(output), result, binary)
    return result


if __name__ == '__main__':
    send(json.load(sys.stdin), sys.stdout.buffer)

#!/usr/bin/env python3
"""Origin-local, transaction-weighted latency bars from causal events and cohorts.

Every bar uses the same completed, fully instrumented request population. Parallel
leader history/report spans are a separate table, never added to request bars.
"""
from __future__ import annotations

import delugi_trace as dt
import argparse
from collections import Counter
from contextlib import contextmanager
import hashlib
from itertools import chain
import json
import math
import os
import time
from pathlib import Path

from cohort_metrics import identity
from cohort_store import ShardedArchive, confined_open

STAGES = ("Batch formation", "Await execution proposal", "Agreement",
          "Contiguous prefix wait", "Payload wait", "Application append")


TRACE_PAGE_EVENTS = 1024
TRACE_PAGE_BYTES = 16 * 1024**2  # Same bound as the control channel.


def _live_pages(controller, replica):
    offset = 0
    finish_deadline = time.monotonic() + 90
    while True:
        record = controller.request(replica, 'causal_trace', offset=offset, limit=TRACE_PAGE_EVENTS)
        # Non-streaming guest controllers otherwise retain every response.
        commands = getattr(controller, 'commands', None)
        if commands and commands[-1] is record:
            commands.pop()
        page = record['reply']['data']
        if page == {'finishing': True}:
            if offset or time.monotonic() >= finish_deadline:
                raise TimeoutError('causal writer did not seal before collection')
            time.sleep(.02)
            continue
        yield page
        offset = page['next_offset']
        if offset is None:
            return


def _checked_pages(pages, replica, *, instance=None, settings=None):
    """Check continuity on every path. Guest replay also requires a complete, run-bound trace."""
    offset, metadata, counts = 0, None, Counter()
    for page in pages:
        fixed = {k: v for k, v in page.items() if k not in ('events', 'offset', 'next_offset')}
        if (type(page['replica']) is not int or page['replica'] != replica
                or type(page['offset']) is not int or page['offset'] != offset
                or type(page['total']) is not int or type(page['dropped']) is not int or
                (metadata is not None and fixed != metadata)):
            raise ValueError('causal trace changed during frozen collection')
        metadata = fixed
        events = page['events']
        if not isinstance(events, list) or len(events) > TRACE_PAGE_EVENTS:
            raise ValueError('oversized or malformed trace page')
        end = offset + len(events)
        expected_next = end if end < page['total'] else None
        if (end > page['total'] or page['next_offset'] != expected_next
                or (expected_next is not None and (type(page['next_offset']) is not int or end == offset))):
            raise ValueError('noncontiguous trace page')
        if instance is not None:
            declared = fixed.get('counts')
            if (fixed.get('schema') not in (dt.CURRENT, dt.LEGACY)
                    or fixed['dropped'] != 0 or fixed['run_error'] is not None
                    or not isinstance(declared, dict) or declared.get('run_context') != 1
                    or any(type(v) is not int or v <= 0 for v in declared.values())
                    or sum(declared.values()) != fixed['total']
                    or any(type(fixed.get(k)) is not int or fixed[k] != settings[k]
                           for k in ('detail_stride', 'max_events'))):
                raise ValueError('incomplete or mismatched Delugi trace metadata')
            for event in events:
                name = event['event']
                if name not in declared or counts[name] >= declared[name]:
                    raise ValueError('unexpected causal event count')
                counts[name] += 1
                if name == 'run_context' and event['detail']['instance'] != instance:
                    raise ValueError('Delugi trace and cohort belong to different runs')
        offset = end
        yield page
    if metadata is None or offset != metadata['total']:
        raise ValueError('truncated causal trace')
    if instance is not None and dict(counts) != metadata['counts']:
        raise ValueError('incomplete causal event counts')


def _stream(pages):
    first_page = next(pages)
    events = chain.from_iterable(p['events'] for p in chain((first_page,), pages))
    return {**{k: v for k, v in first_page.items() if k not in ('events', 'offset', 'next_offset')},
            'events': events}


def trace_stream(controller, replica, instance=None):
    return _stream(_checked_pages(_live_pages(controller, replica), replica, instance=instance,
                                  settings=controller.config['causal_trace'] if instance is not None else None))


def read_trace(controller, replica):
    """Compatibility API for callers that explicitly need a materialized document."""
    trace = trace_stream(controller, replica)
    trace['events'] = list(trace['events'])
    return trace


def _encode(value):
    return json.dumps(value, separators=(',', ':'), allow_nan=False).encode()


@contextmanager
def _private_output(path):
    target = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb')
    try:
        with target:
            yield target
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def spool_trace(controller, replica, path):
    """Freeze private pages once. The controller retains the digest independently."""
    config = controller.config
    digest = hashlib.sha256()
    with _private_output(path) as target:
        for page in _checked_pages(_live_pages(controller, replica), replica,
                                   instance=config['instance'], settings=config['causal_trace']):
            line = _encode(page) + b'\n'
            if len(line) > TRACE_PAGE_BYTES:
                raise ValueError('causal trace page exceeds byte bound')
            digest.update(line)
            target.write(line)
        target.write(_encode({'sha256': digest.hexdigest()}) + b'\n')
    return digest.hexdigest()


@contextmanager
def replay_trace(path, replica, config):
    """Require a full single pass including the hash trailer, even for a partial consumer."""
    digest = hashlib.sha256()
    with confined_open(path.parent, path.name) as source:
        def pages():
            while True:
                line = source.readline(TRACE_PAGE_BYTES + 1)
                if len(line) > TRACE_PAGE_BYTES or not line.endswith(b'\n'):
                    raise ValueError('oversized or truncated causal trace page')
                digest.update(line)
                page = json.loads(line)
                yield page
                if page['next_offset'] is None:
                    break
            expected = _encode({'sha256': digest.hexdigest()}) + b'\n'
            if source.read(len(expected) + 1) != expected:
                raise ValueError('causal trace digest or length mismatch')

        trace = _stream(_checked_pages(pages(), replica, instance=config['instance'],
                                       settings=config['causal_trace']))
        yield trace
        if next(trace['events'], None) is not None:
            raise ValueError('incomplete causal trace replay')
        trace['sha256'] = digest.hexdigest()


def collect(controller, replicas, directory):
    """Same bounded control channel for local and SSH-tunneled replicas."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    files = []
    for replica in replicas:
        path = directory/f'replica-{replica}.json'
        digest = hashlib.sha256()
        with _private_output(path) as target:
            def write(data):
                digest.update(data)
                target.write(data)
            for page in _checked_pages(_live_pages(controller, replica), replica):
                if page['offset'] == 0:
                    metadata = {k: v for k, v in page.items() if k not in ('offset', 'next_offset', 'events')}
                    write(_encode(metadata)[:-1] + b',"events":[')
                else:
                    write(b',')
                write(_encode(page['events'])[1:-1])
            write(b']}\n')
        files.append({'replica': replica, 'path': str(path.resolve()),
                      'sha256': digest.hexdigest(), 'events': metadata['total'],
                      'dropped': metadata['dropped']})
    return {'files': files, 'complete': all(f['dropped'] == 0 for f in files),
            'collection_boundary': 'protocol quiescence, after the measured endpoint'}


@contextmanager
def collected_trace(path, sha256):
    """Stream the compact JSON emitted by collect(), including older single-line exports.

    These files have an ASCII metadata object followed by the final events array.
    Use the standard JSON decoder for each event, including nested or escaped values.
    """
    path = Path(path)
    with confined_open(path.parent, path.name) as source:
        digest = hashlib.sha256()
        decoder = json.JSONDecoder()
        buffer = ''

        def read(size):
            raw = source.read(size)
            digest.update(raw)
            return raw.decode('ascii')

        def refill():
            nonlocal buffer
            block = read(64 * 1024)
            if not block or len(buffer) >= TRACE_PAGE_BYTES:
                raise ValueError('oversized or truncated causal trace record')
            buffer += block

        delimiter = ',"events":['
        while delimiter not in buffer:
            refill()
        header, buffer = buffer.split(delimiter, 1)
        trace = json.loads(header + '}')
        if type(trace.get('total')) is not int or trace['total'] < 0:
            raise ValueError('invalid causal trace population')

        def events():
            nonlocal buffer
            cursor = 0
            for ordinal in range(trace['total']):
                if ordinal:
                    if cursor == len(buffer):
                        buffer, cursor = '', 0
                        refill()
                    if buffer[cursor] != ',':
                        raise ValueError('missing causal trace event delimiter')
                    cursor += 1
                while True:
                    try:
                        value, cursor = decoder.raw_decode(buffer, cursor)
                        break
                    except json.JSONDecodeError:
                        buffer, cursor = buffer[cursor:], 0
                        refill()
                if not isinstance(value, dict):
                    raise ValueError('invalid causal trace event')
                yield value
            if buffer[cursor:] + read(4) != ']}\n' or digest.hexdigest() != sha256:
                raise ValueError('causal trace digest or length mismatch')

        trace['events'] = events()
        yield trace
        if next(trace['events'], None) is not None:
            raise ValueError('incomplete causal trace replay')


def first(events, name, round=None):
    return next((e for e in events if e['event'] == name and
                 (round is None or e['round'] == round)), None)


def request_stages(request, output, sealed, materialized, rounds):
    """Return disjoint intervals; missing/late observations are not zero-filled."""
    round = materialized['round']
    events = rounds.get(round, [])
    release = first(events, 'prefix_release')
    if release is None:
        raise ValueError('missing_prefix_release')
    digest = identity(release['detail']['digest'])
    proposal = next((e for e in events if e['event'] == 'proposal_validated'
                     and identity(e['detail']['digest']) == digest), None)
    decision = next((e for e in events if e['event'] == 'classified'
                     and isinstance(e['detail']['status'], dict)
                     and identity(e['detail']['status'].get('Commit', 'missing')) == digest), None)
    # v2 checks each chain before appending its range. v1 published one
    # descriptor-wide barrier before any output.
    payload = next((e for e in events if e['event'] == 'payload_ready' and (
        'producer' not in e['detail'] or e['detail']['producer'] == materialized['detail'].get('producer'))), None)
    # Recovery authenticates the descriptor alone. Retain the verified
    # completion, but never substitute its arrival for full proposal validation.
    if proposal is None and any(e['event'] == 'descriptor_accepted'
                                and identity(e['detail']['digest']) == digest for e in events):
        raise ValueError('recovered_descriptor_without_local_proposal')
    if proposal is None or decision is None or payload is None:
        raise ValueError('missing_proposal_decision_or_payload')
    points = [request['admitted_us'], sealed['at_us'], proposal['at_us'],
              decision['at_us'], release['at_us'], payload['at_us'], output['materialized_us']]
    if any(type(t) is not int for t in points) or any(a > b for a, b in zip(points, points[1:])):
        raise ValueError('nonsequential_local_boundaries')
    stages = [b-a for a, b in zip(points, points[1:])]
    assert sum(stages) == output['materialized_us']-request['admitted_us']
    return stages


def leader_rows(replica, rounds, current=False):
    rows = []
    for r, events in sorted(rounds.items()):
        sent = next((e for e in events if e['event'] == 'ordering_outbox'
                     and e['detail'].get('kind') == 'PROPOSE'), None)
        if sent is None:
            continue
        markers = {'admission': first(events, 'admission'),
                   'history_quorum': first(events, 'history_quorum'),
                   'input_fixed': first(events, 'input_fixed'), 'proposal': sent}
        report = next((e for e in events if e['event'] == 'dissemination_outbox'
                       and e['detail'].get('kind') == 'REPORT'), None)
        first_stage = 'entry' if current else 'report'
        markers[first_stage] = markers['admission'] if current else report
        times = {k: v['at_us'] if v else None for k, v in markers.items()}
        row = {'replica': replica, 'round': r, **{k+'_us': v for k, v in times.items()}}
        for key, start, end in [('frozen_input_age_ms', 'input_fixed', 'proposal'),
                                ('admission_to_proposal_ms', 'admission', 'proposal'),
                                (first_stage + '_to_input_ms', first_stage, 'input_fixed')]:
            row[key] = None if times[start] is None else (times[end]-times[start])/1000
        history = first(events, 'history_build')
        row['history_assembly_ms'] = (history['at_us']-history['start_us'])/1000 if history else None
        row['history_detail'] = history['detail'] if history else None
        direct = first(events, 'direct_commit')
        row['leader_outbox_to_direct_ms'] = (direct['at_us']-sent['at_us'])/1000 if direct else None
        first_report = first(events, 'history_report_received')
        row['first_history_report_to_quorum_ms'] = (
            (markers['history_quorum']['at_us']-first_report['at_us'])/1000
            if first_report and markers['history_quorum'] else None)
        rows.append(row)
    return rows


@contextmanager
def _analysis_trace(path):
    """Stream controller exports and bound legacy whole-document decoding."""
    with confined_open(path.parent, path.name) as source:
        prefix = source.read(64*1024)
        has_stream = b',"events":[' in prefix and b'"total":' in prefix.split(b',"events":[')[0]
        if not has_stream:
            raw = prefix + source.read(TRACE_PAGE_BYTES+1-len(prefix))
            if len(raw) > TRACE_PAGE_BYTES:
                raise ValueError('oversized legacy document, use a bounded trace export')
            trace = json.loads(raw)
            trace.setdefault('total', len(trace['events']))
            yield trace, hashlib.sha256(raw).hexdigest()
            return
        digest = hashlib.sha256(prefix)
        for block in iter(lambda: source.read(1024*1024), b''):
            digest.update(block)
    with collected_trace(path, digest.hexdigest()) as trace:
        yield trace, digest.hexdigest()


def _leader_events(events, replica, rounds, timers):
    for e in events:
        name = e['event']
        if name in ('main_timer_arm', 'main_timer_expiry', 'catchup_timer_arm',
                    'catchup_timer_expiry', 'no_cer', 'history_ready', 'prefix_advance'):
            timers.append({'replica': replica, **e})
        if name in ('admission', 'history_quorum', 'input_fixed', 'history_build', 'direct_commit',
                    'history_report_received', 'history_ready') or (
                name in ('ordering_outbox', 'dissemination_outbox') and
                e['detail'].get('kind') in ('PROPOSE', 'HISTORY3', 'REPORT')):
            rounds.setdefault(e['round'], []).append(e)
        yield e


def _eligible(request, output, legacy):
    # Presence in the common application log alone never proves admission.
    if 'materialized_us' not in request:
        if not legacy:
            raise ValueError('current receipt lacks materialization eligibility')
        return output is not None and request.get('admitted_us') is not None and request.get('rejected_us') is None
    if request['materialized_us'] is None:
        return False
    if (output is None or request.get('admitted_us') is None or request.get('rejected_us') is not None
            or request['materialized_us'] != output['materialized_us']
            or request['origin'] != output['origin']):
        raise ValueError('eligible request and materialized output disagree')
    return True


def analyze(cohorts, traces, *, allow_unbound_legacy=False):
    from role_summary import aggregate
    roles = []
    archive = ShardedArchive(cohorts)
    sums = [0]*len(STAGES)
    scheduled = completed = covered = 0
    excluded = Counter()
    by_replica, leaders, timers, source_files, history_generation = {}, [], [], [], []
    schedule_sum = 0
    from delugi_trace_index import TraceIndex
    for replica, ledger in archive.ledgers.items():
        file = Path(traces)/f'replica-{replica}.json'
        # Never retain other origins' outputs on this replica. Preserve the
        # first exact ID in log order and exhaust streams for shard hashing.
        own = {}
        for output in archive.rows(replica, 'outputs'):
            if output['origin'] == replica:
                own.setdefault(identity(output['id']), output)
        requests = archive.rows(replica, 'requests')
        if not file.is_file() and next(requests, None) is None:
            continue
        with _analysis_trace(file) as (trace, digest):
            if trace.get('replica') != replica:
                raise ValueError('trace schema/replica mismatch')
            legacy = trace.get('schema') == dt.LEGACY
            rounds = {}
            events = _leader_events(trace['events'], replica, rounds, timers)
            with TraceIndex(dict(trace, events=events), ledger['window_start_us'],
                            allow_unbound_legacy=allow_unbound_legacy and legacy) as index:
                if index.context is not None:
                    if index.context['detail']['instance'] != ledger['manifest']['body']['instance']:
                        raise ValueError('trace and request cohort belong to different runs')
                    roles.append(dict(replica=replica, **index.spans))
                source_files.append({'path': str(file.resolve()), 'sha256': digest,
                                     'events': trace['total'], 'dropped': trace['dropped'],
                                     'run_bound': index.context is not None})
                counts = Counter()
                seen = set()
                for request in requests:
                    key = identity(request['id'])
                    if request['origin'] != replica or key in seen:
                        raise ValueError('wrong or repeated Delugi request')
                    seen.add(key)
                    if not ledger['window_start_us'] <= request['scheduled_us'] < ledger['window_end_us']:
                        continue
                    scheduled += 1
                    counts['scheduled'] += 1
                    output = own.get(key)
                    if not _eligible(request, output, legacy):
                        excluded['unfinished_or_rejected'] += 1
                        continue
                    completed += 1
                    counts['completed'] += 1
                    batch = identity(output['exact_batch_id'])
                    if batch not in index.sealed or batch not in index.materialized:
                        excluded['missing_exact_batch_boundary'] += 1
                        continue
                    try:
                        stages = request_stages(request, output, index.sealed[batch],
                                                index.materialized[batch], index.rounds)
                    except ValueError as error:
                        excluded[str(error)] += 1
                        continue
                    covered += 1
                    counts['covered'] += 1
                    sums = [a+b for a, b in zip(sums, stages)]
                    schedule_sum += request['admitted_us']-request['scheduled_us']
                by_replica[str(replica)] = dict(counts)
        for events in rounds.values():
            events.sort(key=lambda e: e['at_us'])
        leaders.extend(leader_rows(replica, rounds, dt.entry_observations(trace)))
        for r, events in rounds.items():
            ready = first(events, 'history_ready')
            sent = next((e for e in events if e['event'] == 'ordering_outbox'
                         and e['detail'].get('kind') == 'HISTORY3'), None)
            if ready and sent:
                history_generation.append({'replica':replica,'horizon':r,
                    'generation_ms':(sent['at_us']-ready['at_us'])/1000,
                    'encoded_message_bytes':sent['detail'].get('encoded_message_bytes')})
    role_timing = aggregate('delugi', roles) if len(roles) == len(archive.ledgers) else None
    return {'schema': 'delugi-latency-decomposition-v1', 'scheduled': scheduled,
            **({'role_timing': role_timing} if role_timing and role_timing['operations'] else {}),
            'completed': completed, 'covered': covered, 'excluded': dict(excluded),
            'by_replica': by_replica, 'stages': [{'stage': name, 'mean_ms': total/covered/1000 if covered else None}
                                               for name, total in zip(STAGES, sums)],
            'mean_admission_to_append_ms': sum(sums)/covered/1000 if covered else None,
            'mean_schedule_to_admission_ms': schedule_sum/covered/1000 if covered else None,
            'leader_rounds': leaders, 'history_generation':history_generation,
            'timer_events': timers, 'sources': source_files,
            'cohort_index_sha256': archive.index_sha256,
            'contract': ['Origin-local monotonic timestamps only; no subtraction across replicas.',
                         'Arithmetic transaction-weighted means on one identical completed and instrumented cohort.',
                         'Await execution proposal includes dissemination and inclusion waits, which run in parallel.',
                         'Proposal boundary is local full validation of the exact proposal whose round releases the batch.',
                         'Agreement ends at the first final scanner classification; indirect commits remain identifiable in raw traces.',
                         'The agreement bar starts after local full validation, so proposal transit belongs to the preceding stage; leader outbox-to-direct spans separately measure the complete logical PROPOSE-to-CER-quorum cycle.',
                         'Unfinished or missing boundaries are counted separately, never converted to zero latency.',
                         'Leader history and input preparation spans are diagnostics and overlap the request stages.']}


def render(reports, output):
    if not reports or any(r.get('covered',0) <= 0 for r in reports.values()):
        raise ValueError('cannot plot an empty instrumented cohort')
    for report in reports.values():
        means=[stage['mean_ms'] for stage in report['stages']]
        if len(means) != len(STAGES) or any(v is None or not math.isfinite(v) or v < 0 for v in means):
            raise ValueError('missing or invalid stage mean')
        if not math.isclose(sum(means),report['mean_admission_to_append_ms'],rel_tol=1e-9,abs_tol=1e-9):
            raise ValueError('stage means do not sum to the endpoint')
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    figure, axes = plt.subplots(figsize=(10, 4.8), layout='constrained')
    labels = list(reports)
    bottom = [0.0]*len(labels)
    colors = ['#8cb9de', '#487fb2', '#83b83e', '#df9343', '#c779a7', '#e4d96a']
    for i, name in enumerate(STAGES):
        values = [reports[label]['stages'][i]['mean_ms'] for label in labels]
        axes.bar(labels, values, bottom=bottom, label=name, color=colors[i], width=.55)
        bottom = [a+b for a, b in zip(bottom, values)]
    for x, label, height in zip(range(len(labels)), labels, bottom):
        r = reports[label]
        axes.annotate(f"{height:,.0f} ms\n{r['covered']}/{r['scheduled']} requests", (x, height),
                      xytext=(0, 6), textcoords='offset points', ha='center', fontsize=9)
    axes.set_ylabel('Mean admission → append latency (ms)')
    axes.set_title('Local Delugi latency decomposition · completed, instrumented requests')
    axes.set_ylim(0, max(bottom, default=1)*1.3 or 1)
    axes.legend(loc='upper left', bbox_to_anchor=(1, 1), frameon=False)
    axes.spines[['right', 'top']].set_visible(False)
    axes.set_axisbelow(True)
    axes.grid(axis='y', alpha=.2)
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(output, dpi=180)
    plt.close(figure)
    return str(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cohorts', type=Path, required=True)
    parser.add_argument('--traces', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--allow-unbound-legacy', action='store_true')
    args = parser.parse_args()
    report = analyze(args.cohorts, args.traces, allow_unbound_legacy=args.allow_unbound_legacy)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k: report[k] for k in ('scheduled', 'completed', 'covered', 'stages', 'excluded')}))


if __name__ == '__main__':
    main()

"""Reduce a frozen Delugi trace against only this replica's own request credits."""
from collections import deque
import json
from pathlib import Path
import re
import sqlite3
import sys
import time
from contextlib import closing

from cohort_metrics import identity
from cohort_store import MAX_PAGE_ENTRIES
from delugi_trace_index import TraceIndex
import latency_decomposition as detail
from stage_summary import OriginStages


def cap_local_drain(database):
    """Cap the derived local cohort after replay of the original signed pages.

    Leave the signed output prefix and the per-host quiescence times intact.
    Only the SQL copy used for origin credit and censoring changes.
    """
    late = {}
    for i, ledger in database.ledgers.items():
        limit = ledger['window_end_us'] + 5_000_000
        if ledger['observed_us'] > limit:
            late[i] = database.db.execute(
                'UPDATE requests SET done=NULL, observed=NULL WHERE origin=? AND done>?',
                (i, limit)).rowcount
            database.ledgers[i] = dict(ledger, observed_us=limit)
    database.db.commit()
    return late


def reduce_origin(replica, instance, start, end, trace, requests, outputs, *, cutoff=None):
    if (trace.get('schema') not in (detail.dt.CURRENT, detail.dt.LEGACY)
            or trace.get('replica') != replica or trace.get('dropped') != 0
            or trace.get('run_error') is not None or not start < end):
        raise ValueError('incomplete or mismatched Delugi trace')
    with TraceIndex(trace, start) as index:
        if index.context['detail']['instance'] != instance:
            raise ValueError('Delugi trace and cohort belong to different runs')
        report = _reduce_stages(replica, instance, start, end, index, requests, outputs, cutoff)
        if trace.get('spool') is not None:
            stats = trace['spool']
            fields = ('page_events', 'bytes', 'backpressure_count', 'backpressure_us')
            if (not isinstance(stats, dict) or set(stats) != set(fields)
                    or any(type(stats[k]) is not int or stats[k] < 0 for k in fields)
                    or not 1 <= stats['page_events'] <= 1024 or not stats['bytes']):
                raise ValueError('invalid Delugi trace storage counters')
            report['trace_storage'] = dict(stats, events=trace['total'], dropped=trace['dropped'])
        return report


def _reduce_stages(replica, instance, start, end, index, requests, outputs, cutoff):
    stages = OriginStages('delugi', replica, identity(instance))
    sealed, materialized = index.sealed, index.materialized
    if isinstance(outputs, _OutputIndex):
        own = outputs
    else:
        own = {}
        for row in outputs:
            if row['origin'] == replica:
                own.setdefault(identity(row['id']), row)
    seen = set()
    for request in requests:
        key = identity(request['id'])
        if request['origin'] != replica or key in seen:
            raise ValueError('wrong or repeated Delugi request')
        seen.add(key)
        if not start <= request['scheduled_us'] < end:
            continue
        admitted, done = request.get('admitted_us'), request.get('materialized_us')
        if done is None or (cutoff is not None and done > cutoff):
            stages.add(admitted, None, [])
            continue
        output = own.get(key)
        if output is None or output['materialized_us'] != done or request.get('rejected_us') is not None:
            raise ValueError('credited completion differs from Delugi output')
        batch = identity(output['exact_batch_id'])
        if batch not in sealed or batch not in materialized:
            stages.add(admitted, done, [], reason='missing_exact_batch_boundary')
            continue
        try:
            intervals = detail.request_stages(request, output, sealed[batch], materialized[batch], index.rounds)
        except ValueError as exc:
            stages.add(admitted, done, [], reason=str(exc))
        else:
            stages.add_intervals(admitted, done, intervals)
    return dict(stages.report(), **index.spans)


def guest(controller, replica, instance, start, end, *, publication_sender=None, opening=False):
    trace = detail.trace_stream(controller, replica, instance)
    if opening:
        if publication_sender is not None:
            raise ValueError('choose either publication or opening evidence')
        from robustness.wan_silent import observe_opening
        milestones = dict(load_start_us=start)
        trace['events'] = observe_opening(trace['events'], len(controller.config['addresses']), milestones)
    elif publication_sender is not None:
        from robustness.wan_delay import observe_frontiers
        proposals = []
        trace['events'] = observe_frontiers(trace['events'], publication_sender, start, proposals)

    def rows(kind):
        offset, total = 0, None
        while True:
            page = controller.request(replica, kind, offset=offset, limit=MAX_PAGE_ENTRIES)['reply']['data']
            controller.commands.clear()
            entries = page['entries']
            if (page['replica'] != replica or (total is not None and total != page['total'])
                    or page['manifest']['body']['instance'] != instance):
                raise ValueError('inconsistent frozen Delugi stream')
            total = page['total']
            offset += len(entries)
            if (len(entries) > MAX_PAGE_ENTRIES or offset > total or (not entries and offset < total)
                    or page['next_offset'] != (offset if offset < total else None)):
                raise ValueError('invalid Delugi page sequence')
            yield from entries
            if offset == total:
                return

    report = reduce_origin(replica, instance, start, end, trace, rows('cohort'), rows('outputs'))
    if opening:
        report['opening_ordering'] = milestones
    elif publication_sender is not None:
        report['publication_inputs'] = proposals
    return dict(report, loopback_control=controller.traffic[replica])


class _FrozenReader:
    """A successful advancing page renews only the idle clock, never the hard cap."""
    IDLE_SECONDS = 120

    def __init__(self, controller, rows):
        from evidence_progress import evidence_timeout_s
        self.controller = controller
        self.config = controller.config
        self.commands = controller.commands
        self.archive_record = controller.archive_record
        self.start = self.last = time.monotonic()
        self.timeout = evidence_timeout_s(rows)
        self.offsets = {}
        self.pages = 0
        self.longest = 0

    def check(self, command):
        now = time.monotonic()
        if now - self.start >= self.timeout:
            raise TimeoutError(f'frozen Delugi export deadline at {command}, offsets={self.offsets}')
        if now - self.last >= self.IDLE_SECONDS:
            raise TimeoutError(f'stalled Delugi export at {command}, offsets={self.offsets}')
        return now

    def request(self, replica, command, *, offset, limit):
        self.check(command)
        if offset != self.offsets.get(command, 0):
            raise ValueError('noncontiguous frozen Delugi page request')
        record = self.controller.request(replica, command, offset=offset, limit=limit)
        now = self.check(command)
        page = record['reply']['data']
        # Trace sealing may legitimately poll before the first page.
        if command == 'causal_trace' and page == {'finishing': True}:
            return record
        entries = page['events' if command == 'causal_trace' else 'entries']
        end = offset + len(entries)
        if (not isinstance(entries, list) or len(entries) > limit or end > page['total']
                or page['next_offset'] != (end if end < page['total'] else None)
                or (not entries and page['total'] != 0)):
            raise ValueError('nonadvancing or invalid frozen Delugi page')
        self.offsets[command] = page['next_offset']
        self.longest = max(self.longest, now - self.last)
        self.last = now
        self.pages += 1
        return record

    def stats(self):
        end = self.check('seal')
        return dict(pages=self.pages, elapsed_s=end-self.start,
                    max_page_gap_s=self.longest, idle_limit_s=self.IDLE_SECONDS, hard_limit_s=self.timeout)


class _OutputIndex:
    """Bound the origin join cache and spill only locally credited identifiers to disk."""
    def __init__(self, db, outputs, origin):
        self.db = db
        db.executescript("""
            PRAGMA temp_store=FILE;
            PRAGMA cache_size=-8192;
            PRAGMA mmap_size=0;
            CREATE TABLE own(id TEXT PRIMARY KEY, done INTEGER, size INTEGER, batch TEXT) WITHOUT ROWID;
        """)
        # As in the in-memory join, only the first eligible append can count.
        db.executemany("INSERT INTO own VALUES (?,?,?,?) ON CONFLICT(id) DO NOTHING", (
            (identity(r['id']), r['materialized_us'], r['useful_bytes'], identity(r['exact_batch_id']))
            for r in outputs if r['origin'] == origin))
        db.commit()

    def get(self, key):
        found = self.db.execute("SELECT done,size,batch FROM own WHERE id=?", (key,)).fetchone()
        if found is not None:
            return dict(materialized_us=found[0], useful_bytes=found[1], exact_batch_id=found[2])


def _credit_rows(rows, own, cutoff, binding):
    late = 0
    for row in rows:
        done = row['materialized_us']
        if done is not None:
            output = own.get(identity(row['id']))
            if not output or output['materialized_us'] != done or output['useful_bytes'] != row['useful_bytes']:
                raise ValueError('Delugi local credit lacks the matching materialized output')
            if done > cutoff:
                late += 1
                row.update(materialized_us=None, post_handler_published_us=None, all_correct_observed_us=None)
        if (row.get('batch_ready_us') or 0) > cutoff:
            row['batch_ready_us'] = None
        yield row
    binding['after_cap'] = late


def collect_shard(path, controller, replica, snapshot, frozen_at):
    """Seal one local set of detailed pages while the observer is quiescent."""
    import cohort_store
    reader = _FrozenReader(controller, snapshot['executed_count'])
    config = controller.config
    duration = config['sustained']['measurement_ms'] / 1000
    archive = cohort_store.collect_sharded(reader, {replica:snapshot}, path.parent/'local-cohorts',
                                          config['sustained']['warmup_ms']/1000, duration,
                                          {replica:frozen_at}, prefetch=True)
    result = dict(index_sha256=archive.index_sha256, replica=replica, loopback_control=controller.traffic[replica])
    if config.get('causal_trace'):
        result['trace_sha256'] = detail.spool_trace(reader, replica, path.parent/'local-trace.jsonl')
    result['export'] = reader.stats()
    return result


def verify_shard(path, binary, i):
    """Offline guest replay after stopping the validator and sealing pages."""
    import subprocess
    import cohort_store
    import observer_receipts
    import replica_evidence
    from cohort_metrics import batch_position, delugi_batch_positions
    from evidence_progress import evidence_timeout_s
    config = json.loads(path.read_bytes())
    archive = cohort_store.ShardedArchive(path.parent/'local-cohorts/index.json')
    timeout = evidence_timeout_s(archive.ledgers[i]['output_prefix_count'])
    verified = json.loads(subprocess.check_output([str(binary), '--protocol', 'delugi', '--config', str(path),
        '--verify-workload-shard', str(archive.path), '--id', str(i)], timeout=timeout))
    if (verified['verified_replica'] != i or verified['index_sha256'] != archive.index_sha256
            or verified['signed_manifests'] != 1 or set(archive.ledgers) != {i}):
        raise ValueError('Delugi replica verifier scope mismatch')
    ledger = archive.ledgers[i]
    start, end = ledger['window_start_us'], ledger['window_end_us']
    cutoff = min(ledger['observed_us'], end+5_000_000)
    # The controller's quiesce request can arrive after the common deadline.
    # Authenticate the complete freeze, then censor at the declared limit.
    positions, seen = {}, set()
    window_bytes = total_bytes = 0
    by_position = delugi_batch_positions(archive.ledgers)
    for b in archive.rows(i, 'batches'):
        key = identity(b['exact_batch_id'])
        pos = batch_position(b) if by_position else key
        if key in seen or pos in positions:
            raise ValueError('duplicate exact batch or producer-height')
        seen.add(key)
        positions[pos] = key
        total_bytes += b['payload_bytes']
        if start <= b['materialized_us'] < end:
            window_bytes += b['payload_bytes']
    del seen
    instance = config['instance']
    binding = dict(index=archive.index_sha256, positions=positions, window_bytes=window_bytes,
                   total_bytes=total_bytes, quiesced_us=ledger['observed_us']-end)
    result = dict(verification=verified)
    # An empty filename opens a private temporary SQLite database. Read each
    # request pass from the hashed pages, retaining neither full rows nor a
    # second copy of the committee output in Python.
    with closing(sqlite3.connect('')) as db:
        own = _OutputIndex(db, archive.rows(i, 'outputs'), i)
        if config.get('causal_trace'):
            rows = _credit_rows(archive.rows(i, 'requests'), own, cutoff, binding)
            with detail.replay_trace(path.parent/'local-trace.jsonl', i, config) as trace:
                result['stages'] = reduce_origin(i, instance, start, end, trace, rows, own)
            binding['trace_sha256'] = trace['sha256']
        warmup = config['sustained']['warmup_ms']*1000
        full = dict(ledger, observed_us=cutoff, window_start_us=start-warmup)
        rows = _credit_rows(archive.rows(i, 'requests'), own, cutoff, binding)
        result['report'] = replica_evidence.summarize('delugi', identity(instance), i, full,
            rows, [], binding=binding, size=config['sustained']['useful_bytes'],
            count=observer_receipts.configured_counts(config)[i], warmup_us=warmup)
    return result


def finish_shards(result, config, shards):
    import observer_receipts
    import replica_evidence
    counts = observer_receipts.configured_counts(config)
    reports, positions = [], {}
    for i in range(len(config['addresses'])):
        item = shards[i]
        r, auth = item['report'], item['verification']
        if (auth['verified_replica'] != i or auth['verified_requests'] != counts[i]
                or r['binding']['index'] != auth['index_sha256']
                or auth['index_sha256'] != result['shards'][i]['index_sha256']):
            raise ValueError('wrong or substituted Delugi observer shard')
        if config.get('causal_trace'):
            digest = r['binding'].get('trace_sha256')
            if (not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)
                    or digest != result['shards'][i].get('trace_sha256')):
                raise ValueError('wrong or substituted Delugi trace')
        for pos, value in r['binding']['positions'].items():
            if positions.setdefault(pos, value) != value:
                raise ValueError('conflicting Delugi digest at a producer-height position')
        reports.append(r)
    load = config['sustained']
    stages = [shards[i]['stages'] for i in range(len(reports))] if config.get('causal_trace') else None
    cohort = replica_evidence.finish(result, reports, 'delugi', identity(config['instance']),
        [counts[i] for i in range(len(counts))], (load['measurement_ms']+load['warmup_ms'])*1000,
        load['useful_bytes'], stages, warmup_us=load['warmup_ms']*1000)
    receipt = result['observer_receipt']
    reference = reports[receipt['reference_replica']]['binding']
    def full(k):
        return cohort[k]+cohort.get('warmup', {}).get(k, 0)
    if (full('scheduled') != receipt['scheduled'] or full('admitted') != receipt['admitted']
            or full('completed') + sum(r['binding']['after_cap'] for r in reports) != receipt['local_completed']
            or reference['total_bytes'] != receipt['reference_m_out_bytes']):
        raise ValueError('Delugi origin reports differ from signed committee receipts')
    cohort['window']['m_out_bytes'] = reference['window_bytes']
    cohort['finite_run'] = dict(m_out_bytes=reference['total_bytes'],
                                u_out_bytes=receipt['reference_unique_eligible_u_out_bytes'])
    result['cohort_authentication'] = {i:s['verification'] for i,s in shards.items()}
    result['cohort'] = cohort
    elapsed = sum(r['elapsed_us'] for r in reports)
    return elapsed/cohort['completed']/1000 if cohort['completed'] else None


if __name__ == '__main__':
    from run_network import Controller
    path = Path(sys.argv[1])
    config = json.loads(path.read_text())
    if sys.argv[2] == 'verify':
        print(json.dumps(verify_shard(path, sys.argv[4], int(sys.argv[3]))))
        sys.exit(0)
    replica = int(sys.argv[3] if sys.argv[2] == 'collect' else sys.argv[2])
    addresses = config['control_addresses']
    if addresses[replica].rsplit(':', 1)[0] != '127.0.0.1':
        raise ValueError('stage collector requires a replica-local control socket')
    controller = Controller(config, path.parent, range(len(addresses)))
    # This guest does not export a command transcript. Retain only the active page.
    controller.commands = deque(maxlen=1)
    if sys.argv[2] == 'collect':
        options = json.load(sys.stdin)
        print(json.dumps(collect_shard(path, controller, replica, **options)))
    else:
        start, end = map(int, sys.argv[3:5])
        opening = sys.argv[5:] == ['--opening']
        sender = None if len(sys.argv)==5 or opening else int(sys.argv[5])
        if len(sys.argv)>6 or sender is not None and not 0 <= sender < len(addresses):
            raise ValueError('invalid publication observer')
        print(json.dumps(guest(controller, replica, config['instance'], start, end,
                               publication_sender=sender, opening=opening)))

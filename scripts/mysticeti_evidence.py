"""Compact healthy Mysticeti-C receipts after mandatory local signed-WAL replay.

The WAL reader checks every batch, output and membership bitmap (including
warmup). Keep absolute times local. Send complete-block fingerprints, origin
counts at each block, and exact compressed latency/censor distributions.
"""
from array import array
from pathlib import Path

from baselines import mysticeti, mysticeti_receipts as receipts, mysticeti_wal
from baselines import native_cohort_store as store, unified_native_output as proofs
from cohort_store import sha_file
from replica_evidence import fingerprint, finish, full_count, summarize


PROFILE = 'mysticeti-c'


def _scope(cfg):
    counts = cfg['counts']
    prefix = cfg.get('discard_prefix_s', 0)
    if (cfg.get('population_profile') != 'compact-n10-n50-v1' or cfg.get('warmup') != 0
            or cfg.get('case') != 'healthy' or cfg.get('faulty') or cfg.get('drain') != 5
            or type(prefix) is not int or not 0 <= prefix < cfg['duration']
            or cfg.get('pause_replica') is not None or cfg.get('omit_replica') is not None
            or cfg['correct'] != list(range(len(counts))) or not counts
            or sum(counts) != cfg['rate'] * cfg['duration']):
        raise ValueError('invalid Mysticeti compact evidence scope')
    total = sum(counts)
    if any(c != (total + len(counts)-1-i)//len(counts) for i, c in enumerate(counts)):
        raise ValueError('invalid Mysticeti global round-robin counts')


def _requests(path, receipt, cfg, cutoff, credited):
    """Scan one frozen journal. Only origin-local arrays scale with load.

    Ordering and payload identity have already been verified independently
    against the WAL. Reconstruct first eligible output in append order, check
    the six local bitmaps exactly, then censor rows strictly after cutoff.
    """
    header = receipt['header']
    i, size = header['origin'], header['useful_bytes']
    count = cfg['counts'][i]
    begin, end = header['window_start_us'], header['window_end_us']
    admission, ready, done = (array('q', [-1]) * count for _ in range(3))
    seen = bytearray(count)
    queued = bytearray(count)
    batch = start = None
    for row in store.journal_rows(path):
        event = row['event']
        at = row['elapsed_us']
        if type(at) is not int or not 0 <= at <= header['frozen_us']:
            raise ValueError('Mysticeti event outside the frozen interval')
        if event == 'start':
            if (start is not None or at != begin or row['global_rate'] != cfg['rate']
                    or row['honest_origin_count'] != len(cfg['counts']) or row['origin_rank'] != i):
                raise ValueError('Mysticeti generator origin or global schedule differs')
            start = row
            continue
        if event == 'batch':
            batch = row['exact_batch_id']
            credited.append(0)
            continue
        if event == 'arrivals_finished':
            continue
        if event not in ('admitted', 'batch_ready', 'native_enqueued', 'not_admitted', 'materialized'):
            raise ValueError('unknown Mysticeti journal event')
        seq = row['sequence']
        if type(seq) is not int or seq < 0:
            raise ValueError('invalid Mysticeti sequence')
        if event == 'materialized':
            if batch is None or row['exact_batch_id'] != batch:
                raise ValueError('Mysticeti transaction outside its native batch')
            # The signed WAL also covers foreign and out-of-population data.
            if row['origin'] != i or seq >= count or row['useful_bytes'] != size:
                continue
            if not seen[seq]:
                seen[seq] = 1
                if admission[seq] >= 0:
                    done[seq] = at
                    credited[-1] += 1
            if row['origin_eligible'] is not (done[seq] >= 0):
                raise ValueError('Mysticeti append-time eligibility differs')
            continue
        if (row['origin'] != i or seq >= count or row['useful_bytes'] != size
                or row['request_id'] != mysticeti.cohort_request_id(i, seq, size)):
            raise ValueError('Mysticeti stage differs from finite origin identity')
        if event == 'admitted':
            if admission[seq] >= 0 or start is None or not begin <= at < end:
                raise ValueError('duplicate or out-of-window Mysticeti admission')
            admission[seq] = at
        elif event == 'batch_ready':
            if not 0 <= admission[seq] <= at or ready[seq] >= 0:
                raise ValueError('Mysticeti batch readiness differs from admission')
            ready[seq] = at
        else:
            # not_admitted is a failed *native enqueue*, after application
            # admission. It may never erase an admission from the denominator.
            if queued[seq] or not 0 <= ready[seq] <= at:
                raise ValueError('invalid Mysticeti enqueue outcome')
            queued[seq] = 1
    if start is None or len(credited) != header['batch_count']:
        raise ValueError('Mysticeti missing generator epoch or batch boundaries')
    streams = {}
    for name in (*receipts.LOCAL, 'materialized'):
        with receipts.bitmap(receipt, name, i) as f:
            streams[name] = b''.join(f.read(min(receipts.CHUNK, (count+7)//8-k))
                                     for k in range(0, (count+7)//8, receipts.CHUNK))
    for seq in range(count):
        a, b, d = admission[seq], ready[seq], done[seq]
        actual = (a >= 0, b >= 0, d >= 0, bool(seen[seq]), begin <= a < end, begin <= d < end, bool(seen[seq]))
        if any(bool(bits[seq//8] & (1 << (seq%8))) != value for bits, value in zip(streams.values(), actual)):
            raise ValueError('Mysticeti journal membership differs from native bitmap')
        if d >= 0 and d < a:
            raise ValueError('Mysticeti materialization precedes admission')
        # This per-origin sequence maps one-to-one to the deterministic ID.
        yield dict(origin=i, sequence=seq, id=seq, useful_bytes=size,
                   scheduled_us=begin + store.native_arrival_offset(start, seq),
                   admitted_us=a if a >= 0 else None, batch_ready_us=b if 0 <= b <= cutoff else None,
                   materialized_us=d if 0 <= d <= cutoff else None)


def _terminal(proof):
    return fingerprint(dict(batch_count=proof['batch_count'], output_count=proof['native_output_count'],
                            payload_bytes=proof['payload_bytes'], output_hash=proof['output_hash'],
                            batch_hash=proof['batch_hash']))


def report(root, request, native):
    cfg, i = request['settings'], request['host']['replica']
    _scope(cfg)
    receipt = proofs._receipt(root, i, cfg)
    header, proof = receipt['header'], native['proof']
    receipts.bind_wal_fidelity({i:receipt}, {i:proof}, [i])
    journal = root/'cohort.jsonl'
    if (proof['reader_sha256'] != sha_file(Path(mysticeti_wal.__file__))
            or proof['full_journal_sha256'] != native['journal_sha256']
            or len(mysticeti_wal.committee_keys(root/'observer/committee.yaml')) != len(cfg['counts'])
            or native['committee_sha256'] != sha_file(root/'observer/committee.yaml')
            or native['committee_sha256'] != sha_file(root/'fixture/genesis/committee.yaml')
            or native['frozen_us'] != header['frozen_us']
            or native['declared_observed_us'] != receipt['declared_observed_us']
            or header['window_end_us'] - header['window_start_us'] != round(cfg['duration']*1e6)
            or receipt['declared_observed_us'] != header['window_end_us'] + 5_000_000):
        raise ValueError('Mysticeti replay bound to another committee, journal or deadline')
    # Freeze completes at a block boundary. Preserve its full WAL proof even
    # when the export finishes after the declared maximum observation window.
    cutoff = min(header['frozen_us'], receipt['declared_observed_us'])
    ledger = dict(window_start_us=header['window_start_us'], window_end_us=header['window_end_us'],
                  observed_us=cutoff, batch_ready_precedes_materialization=False)
    prefix = [fingerprint(checkpoint) for checkpoint in receipts.checkpoints(receipt)]
    credited = []
    binding = dict(plan_sha256=request['plan_sha256'], committee=native['committee_sha256'],
                   replay=fingerprint(native), requested_us=header['requested_us'],
                   full_origin_outputs_per_block=credited)
    reduced = summarize(PROFILE, request['nonce'], i, ledger, _requests(journal, receipt, cfg, cutoff, credited),
                        prefix, binding=binding, size=cfg['useful_bytes'], count=cfg['counts'][i],
                        warmup_us=cfg.get('discard_prefix_s', 0)*1_000_000)
    if sha_file(journal) != proof['full_journal_sha256']:
        raise ValueError('Mysticeti replay journal changed during reduction')
    return reduced


def complete(result, cfg, nonce, ceremony, reports):
    """Check replay and eligibility bindings before crediting any outputs."""
    _scope(cfg)
    correct = cfg['correct']
    if (len(reports) != len(correct) or set(ceremony) != {str(i) for i in correct}
            or set(result['hosts']) != set(correct)
            or len({r['binding']['plan_sha256'] for r in reports}) != 1):
        raise ValueError('missing Mysticeti replica or committee evidence')
    committees = {ceremony[str(i)]['committee_sha256'] for i in correct}
    if len(committees) != 1:
        raise ValueError('Mysticeti ceremony committees differ')
    reader = sha_file(Path(mysticeti_wal.__file__))
    admitted = completed = 0
    native = {}
    for i, row in enumerate(reports):
        state = result['hosts'][i]['result']
        n = native[i] = state['native_output']
        proof, b = n['proof'], row['binding']
        credits = b['full_origin_outputs_per_block']
        if (state['replica'] != i or state['status'] != 'completed'
                or b['committee'] not in committees or n['committee_sha256'] != b['committee']
                or b['replay'] != fingerprint(n) or proof['status'] != 'verified'
                or proof['reader_sha256'] != reader or proof['full_journal_sha256'] != n['journal_sha256']
                or not all(proof[k] is True for k in ('full_journal_equal','exact_checkpoint_sequence_equal',
                                                       'materialized_membership_equal'))
                or len(row['prefix']) != proof['batch_count'] or len(credits) != len(row['prefix'])
                or (row['prefix'] and row['prefix'][-1] != _terminal(proof))
                or any(type(c) is not int or c < 0 for c in credits)
                or sum(credits) > proof['native_output_count']
                or not full_count(row, 'completed') <= sum(credits) <= full_count(row, 'admitted')
                or (n['frozen_us'] <= n['declared_observed_us']
                    and full_count(row, 'completed') != sum(credits))
                or row['drain_us'] != 5_000_000 + min(0, n['frozen_us']-n['declared_observed_us'])):
            raise ValueError('Mysticeti prefix, replay or eligibility binding differs')
        if b['requested_us'] < n['declared_observed_us']:
            barrier = result['adaptive_drain']
            if (sorted(barrier['ready']) != correct or i not in barrier['release_sent']
                    or full_count(row, 'admitted') != full_count(row, 'completed')):
                raise ValueError('Mysticeti early freeze without all-origin completion')
        admitted += full_count(row, 'admitted')
        completed += sum(credits)
    cohort = finish(result, reports, PROFILE, nonce, cfg['counts'], round(cfg['duration']*1e6),
                    cfg['useful_bytes'], warmup_us=cfg.get('discard_prefix_s', 0)*1_000_000)
    # Prefix agreement implies every host has exactly the shortest complete
    # prefix in common. First eligible origin outputs in it count once, even
    # if the same transaction appears a second time in some longer prefix.
    common = min(len(r['prefix']) for r in reports)
    everywhere = sum(sum(r['binding']['full_origin_outputs_per_block'][:common]) for r in reports)
    agreement = dict(replicas_agree_on_common_prefix=True, complete_block_prefixes_verified=True,
                     common_blocks=common, native_order_fidelity=dict(status='verified',
                         scope='signature-checked WAL block bytes and local CommitData through each complete-block freeze',
                         not_established=['consensus commit certificate', 'durable fsync', 'admission timestamps']))
    cohort['agreement'].update(agreement)
    result.update(cohort=cohort, agreement=agreement, native_output=native,
                  observer_finite_output_receipt=dict(
                      scope='continuous input including warmup, through the native complete-block freeze',
                      planned=sum(cfg['counts']), admitted=admitted, local_completed=completed,
                      all_correct_completed=everywhere, agreement=agreement))

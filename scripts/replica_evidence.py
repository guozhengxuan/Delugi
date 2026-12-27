"""Post-verification reduction for healthy sweeps on authenticated hosts.

Raw signed journals stay on their source host. SSH authenticates the report;
it is not an independently replayable committee archive. Export exact sorted
latencies and censor ages as delta-coded microseconds, never transaction data.
"""
import base64
import hashlib
import heapq
import itertools
import json
import struct
import zlib

from cohort_metrics import ENDPOINT, _validate_request, window_stability


def fingerprint(row):
    return hashlib.sha256(json.dumps(row, separators=(',', ':'), sort_keys=True,
                                     allow_nan=False).encode()).hexdigest()


def pack(values):
    # Maintain the v1 encoding while bounding the temporary delta buffer.
    previous = 0
    buf = bytearray()
    compressor = zlib.compressobj(1)
    chunks = []
    if isinstance(values, list):
        values.sort()
    else:
        values = sorted(values)
    for x in values:
        buf.extend(struct.pack('<I', x-previous))
        previous = x
        if len(buf) == 65536:
            chunks.append(compressor.compress(buf))
            buf.clear()
    chunks.extend((compressor.compress(buf), compressor.flush()))
    return base64.b64encode(b''.join(chunks)).decode('ascii')


def unpack(text, count, maximum):
    # heapq.merge primes every origin at once. Do not retain one inflated
    # distribution per stream. Reject extra members, trailing bytes and bombs.
    if type(count) is not int or count < 0 or not isinstance(text, str):
        raise ValueError('invalid latency population')
    expected = 4 * count
    if len(text) > 4 * ((expected + expected // 100 + 128 + 2) // 3):
        raise ValueError('oversized latency distribution')
    decoder = zlib.decompressobj()
    stamp = consumed = 0
    carry = b''
    try:
        for offset in range(0, len(text), 16384):
            chunk = text[offset:offset+16384]
            if '=' in chunk and offset + len(chunk) != len(text):
                raise ValueError('interior padding')
            pending = base64.b64decode(chunk, validate=True)
            while pending:
                data = decoder.decompress(pending, min(65536, expected-consumed+1))
                consumed += len(data)
                if consumed > expected or decoder.unused_data:
                    raise ValueError('invalid latency distribution length')
                pending = decoder.unconsumed_tail
                data = carry + data
                end = len(data) & ~3
                carry = data[end:]
                for delta, in struct.iter_unpack('<I', memoryview(data)[:end]):
                    stamp += delta
                    if stamp > maximum:
                        raise ValueError('latency exceeds observation interval')
                    yield stamp
    except (ValueError, zlib.error) as exc:
        raise ValueError('invalid encoded latency distribution') from exc
    if consumed != expected or not decoder.eof or carry:
        raise ValueError('invalid latency distribution length')


def summarize(protocol, run, i, ledger, rows, prefix, *, binding, size, count, warmup_us=0):
    start, end, cutoff = (ledger[k] for k in ('window_start_us','window_end_us','observed_us'))
    if type(warmup_us) is not int or warmup_us < 0:
        raise ValueError('invalid offered warmup')
    load_start = start
    start += warmup_us
    ledger = dict(ledger, window_start_us=start)
    pre = dict(duration_us=warmup_us, scheduled=0, admitted=0, completed=0, rejected=0,
               elapsed_us=0, outputs_during_measurement=0)
    if not start < end <= cutoff <= end + 5_000_000:
        raise ValueError('invalid measurement or drain interval')
    admitted, observed, censored, seen = 0, [], [], set()

    planned_done, planned_open, outputs = [], [], []
    rejected = 0
    def timing_rows(_):
        nonlocal admitted, rejected
        for seq, r in enumerate(rows):
            if r['sequence'] != seq or r['useful_bytes'] != size or seq >= count:
                raise ValueError('unexpected finite origin request')
            key = r.get('request_id', r.get('id'))
            if isinstance(key, list):
                key = bytes(key)
            if key in seen:
                raise ValueError('duplicate origin request')
            seen.add(key)
            _validate_request(r, i, cutoff, ledger.get('collected_us'),
                              batch_ready_available=ledger.get('batch_ready_available', True),
                              batch_ready_precedes_materialization=ledger.get('batch_ready_precedes_materialization', True))
            s, a, d = r['scheduled_us'], r.get('admitted_us'), r.get('materialized_us')
            if not load_start <= s < end or (a is not None and a >= end):
                raise ValueError('request outside offered window')
            # Verify all rows and the entire output prefix, including warmup.
            # Membership uses the intended arrival, even across a queueing delay.
            if s < start:
                if seq != pre['scheduled']:
                    raise ValueError('non-prefix warmup population')
                pre['scheduled'] += 1
                pre['rejected'] += int(r.get('rejected_us') is not None)
                if a is not None:
                    pre['admitted'] += 1
                    if d is not None:
                        pre['completed'] += 1
                        pre['elapsed_us'] += d-a
                        pre['outputs_during_measurement'] += int(start <= d < end)
                continue
            rejected += int(r.get('rejected_us') is not None)
            if d is None:
                planned_open.append(cutoff-s)
            else:
                planned_done.append(d-s)
                if d < end:
                    outputs.append(d)
            if a is not None:
                admitted += 1
                if d is None:
                    censored.append(cutoff-a)
                else:
                    observed.append(d-a)
            yield s, a, d, r.get('rejected_us')
    stability = window_stability({i: ledger}, [i], timing_rows)
    if len(seen) != count or ((censored or pre['admitted'] != pre['completed']) and cutoff < end+5_000_000):
        raise ValueError('incomplete origin or premature censoring')
    seen.clear()
    outputs.sort()
    first = (outputs[0] if outputs else end)-start
    tail = end-(outputs[-1] if outputs else start)
    inside = max((b-a for a,b in itertools.pairwise(outputs)), default=None)
    gaps = dict(origin=i, outputs=len(outputs), first_output_ms=first/1000 if outputs else None,
                terminal_gap_ms=tail/1000, max_inter_output_ms=inside/1000 if inside is not None else None,
                max_gap_ms=max(first, tail, inside or 0)/1000)
    del outputs
    report = dict(schema=1, rejected=rejected, gaps=gaps, elapsed_us=sum(observed),
                  scheduled_observed=pack(planned_done), scheduled_censored=pack(planned_open), protocol=protocol, run=run, origin=i, scheduled=count-pre['scheduled'],
                  admitted=admitted, completed=len(observed), useful_bytes=size,
                  duration_us=end-start, drain_us=cutoff-end, stability=stability,
                  observed=pack(observed), censored=pack(censored), binding=binding, prefix=prefix)
    if warmup_us:
        report['warmup'] = pre
    return dict(report, sha256=fingerprint(report))


def ranks(reports, scheduled=False):
    # Pool the individual observations. An average of local percentiles would
    # bias uneven populations and lose the censoring bound.
    population = 'scheduled' if scheduled else 'admitted'
    n = sum(r[population] for r in reports)
    done = sum(r['completed'] for r in reports)
    targets = {p: (n*p+99)//100 for p in (50,95,99)}
    samples = {}
    streams = []
    for r in reports:
        for closed in (True, False):
            count = r['completed'] if closed else r[population]-r['completed']
            label = ('scheduled_' if scheduled else '') + ('observed' if closed else 'censored')
            data = unpack(r[label], count, r['duration_us'] + r['drain_us'])
            streams.append(zip(data, itertools.repeat(closed)))
    earliest, index, lower = None, 0, {}
    wanted = set(targets.values())
    for ordinal, (value, closed) in enumerate(heapq.merge(*streams), 1):
        if ordinal in wanted:
            lower[ordinal] = value/1000
        if closed:
            index += 1
            if index in wanted:
                samples[index] = value
        elif earliest is None:
            earliest = value
    result = dict(population=n, completed=done, unfinished=n-done)
    for p, rank in targets.items():
        candidate = samples.get(rank)
        exact = candidate is not None and (earliest is None or candidate <= earliest)
        result[f'p{p}'] = dict(value_ms=candidate/1000 if exact else None, lower_bound_ms=lower.get(rank),
                               status='observed' if exact else ('censored' if rank else 'empty'))
    return result


def merge(reports, protocol, run, counts, duration_us, size):
    if not counts or len(reports) != len(counts):
        raise ValueError('missing replica evidence')
    reference = max((r['prefix'] for r in reports), key=len)
    stability = None
    origins = []
    for i, (r, scheduled) in enumerate(zip(reports, counts)):
        if (r.get('sha256') != fingerprint({k:v for k,v in r.items() if k != 'sha256'})
                or (r['schema'], r['protocol'], r['run'], r['origin'], r['scheduled'], r['duration_us'],
                    r['useful_bytes']) != (1, protocol, run, i, scheduled, duration_us, size)
                or not r['binding'] or not 0 <= r['drain_us'] <= 5_000_000
                or not 0 <= r['completed'] <= r['admitted'] <= scheduled
                or (r['drain_us'] < 5_000_000 and r['completed'] != r['admitted'])):
            raise ValueError('replica evidence identity, population or timing mismatch')
        if r['prefix'] != reference[:len(r['prefix'])]:
            raise ValueError('inconsistent verified output prefix')
        s = r['stability']
        if (s['origin_duration_us'] != {str(i):duration_us} or len(s['samples']) != 11 or len(s['intervals']) != 10
                or sum(row['scheduled'] for row in s['intervals']) != scheduled
                or sum(row['admitted'] for row in s['intervals']) != r['admitted']
                or sum(row['completed'] for row in s['intervals']) + s['samples'][-1]['pending_admitted'] != r['admitted']):
            raise ValueError('invalid origin subwindows')
        if stability is None:
            stability = json.loads(json.dumps(s))
        else:
            stability['origin_duration_us'].update(s['origin_duration_us'])
            for key, label in [('intervals','interval'), ('samples','boundary')]:
                for j, row in enumerate(s[key]):
                    if row[label] != j:
                        raise ValueError('invalid relative window index')
                    for name, value in row.items():
                        if name != label:
                            stability[key][j][name] += value
        origins.append({k:r[k] for k in ('origin','scheduled','admitted','completed','drain_us','sha256')})
    scheduled = sum(counts)
    lat = ranks(reports)
    admitted, completed = lat['population'], lat['completed']
    pending = stability['samples'][-1]['pending_admitted']
    window_done = admitted-pending
    seconds = duration_us/1e6
    return dict(schema=1, endpoint_contract=ENDPOINT, scheduled=scheduled, admitted=admitted, completed=completed,
                unadmitted=scheduled-admitted, unfinished=scheduled-completed, admitted_unfinished=admitted-completed,
                rejected=sum(r["rejected"] for r in reports), scheduled_to_output=ranks(reports, True), origins=origins,
                admission_to_output=lat, agreement=dict(prefix_units=[len(r['prefix']) for r in reports],
                    scope='native ordered unit SHA256 overlap' if protocol!='delugi' else 'verified separately by live prefix and signed receipts'),
                window=dict(stability=stability, pending_at_end=pending, offered_tps=scheduled/seconds,
                            admission_tps=admitted/seconds, unique_completion_tps=window_done/seconds,
                            completion_count=window_done, admission_count=admitted, u_out_bytes=window_done*size),
                evidence_scope='replica-local native replay and reduction over authenticated control channels')


def full_count(report, name):
    return report[name] + report.get('warmup', {}).get(name, 0)


def finish(result, reports, protocol, run, counts, duration_us, size, stages=None, *,
           warmup_us=0):
    """Validate every host before announcing a compact result."""
    # Counts and duration supplied by the native verifiers span the full
    # continuous load. Recompute the prefix from the global round-robin plan.
    if type(warmup_us) is not int or not 0 <= warmup_us < duration_us:
        raise ValueError('invalid measurement boundary')
    if any(r.get('warmup', {}).get('duration_us', 0) != warmup_us for r in reports):
        raise ValueError('origin warmup differs from trial')
    measured = counts
    if warmup_us:
        n = len(counts)
        total = sum(counts)
        prefix, remainder = divmod(total * warmup_us, duration_us)
        if remainder or not n or list(counts) != [(total+n-1-i)//n for i in range(n)]:
            raise ValueError('warmup requires an exact all-origin rate plan')
        measured = [count - (prefix+n-1-i)//n for i,count in enumerate(counts)]
        for i,r in enumerate(reports):
            p = r['warmup']
            if (i >= n or p['scheduled'] != counts[i]-measured[i]
                    or any(type(v) is not int or v < 0 for v in p.values())
                    or not p['outputs_during_measurement'] <= p['completed'] <= p['admitted']
                    or p['admitted'] + p['rejected'] > p['scheduled']
                    or (p['admitted'] > p['completed'] and r['drain_us'] < 5_000_000)):
                raise ValueError('invalid warmup evidence')
    cohort = merge(reports, protocol, run, measured, duration_us-warmup_us, size)
    if warmup_us:
        cohort['warmup'] = dict(duration_us=warmup_us, **{
            key:sum(r['warmup'][key] for r in reports) for key in
            ('scheduled','admitted','completed','rejected','outputs_during_measurement')})
        cohort['measurement_us'] = duration_us-warmup_us
        cohort['window']['membership'] = 'scheduled during measurement, excluding warmup carry-over'
        result['warmup_us'] = warmup_us
    result['output_gaps'] = [r['gaps'] for r in reports if r['scheduled']]
    result['replica_evidence'] = reports
    result['replica_evidence_bytes'] = sum(len(json.dumps(r, separators=(',', ':'), allow_nan=False).encode())
                                           for r in reports) + len(reports) + 1
    if stages is not None:
        from stage_summary import merge as merge_stages
        merge_stages(stages, protocol, run, range(len(counts)), expected=cohort)
        for s in stages:
            r = reports[s['replica']]
            if s['total_us'] > r['elapsed_us'] or (s['covered'] == r['completed'] and s['total_us'] != r['elapsed_us']):
                raise ValueError('stage duration differs from verified origin')
        result.update(origin_stages=stages, stage_run_id=run)
    return cohort


def native_report(root, request, state):
    """Recheck bindings and locally hash each ordered native batch/header."""
    from baselines import native_cohort_store, simpleit_remote
    from cohort_store import sha_file
    from run_raptr_sustained import journal
    cfg, protocol, i = request['settings'], request['protocol'], request['host']['replica']
    if state['status'] != 'completed' or state['replica'] != i:
        raise ValueError('unverified native host')
    if protocol == 'mysticeti':
        from mysticeti_evidence import report
        return report(root, request, state['native_output'])
    archive = native_cohort_store.ShardedArchive(root/'cohorts/index.json')
    if archive.index_sha256 != state['cohort_archive']['sha256'] or set(archive.ledgers) != {i}:
        raise ValueError('native archive identity differs')
    ledger = archive.ledgers[i]
    native_warmup = cfg.get('warmup', 0) * 1_000_000
    if native_warmup:
        # Autobahn timestamps are relative to its native epoch. Summarize
        # the entire authenticated stream and apply the boundary exactly once.
        if protocol != 'autobahn' or ledger['window_start_us'] != native_warmup:
            raise ValueError('unexpected native warmup boundary')
        ledger = dict(ledger, window_start_us=0)
    binding = dict(index_sha256=archive.index_sha256, plan_sha256=request['plan_sha256'])
    if protocol == 'simpleit-mempool':
        fixture = root/'fixture'
        run = json.loads((fixture/'remote-run.json').read_bytes())
        authority, key = simpleit_remote.check_scope(fixture, i, cfg, run)
        proof = state['native_verification']
        files = state['evidence_sha256']
        if (not proof['verified'] or proof['id'] != i or run['run_id'] != request['nonce']*2
                or set(files) != set(simpleit_remote.evidence_files(root,i))
                or any(sha_file(root/f) != digest for f,digest in files.items())):
            raise ValueError('Simple-IT evidence or verification scope changed')
        observer = fixture/f'observer-{i}'
        body = json.loads((observer/'final.json').read_bytes())['body']
        simpleit_remote.verify_role_binding(body, state['origin_stages'])
        binding.update(authority=authority, public=key, final=sha_file(observer/'final.json'))
        prefix = [fingerprint([row['ordinal'],row['round'],row['header'],row['native_header_bincode_hex']])
                  for row in journal(observer/'output.jsonl')]
    elif protocol == 'autobahn':
        native = state['native_output']
        proof, = native['proof']['replicas']
        receipt = ledger['native_receipt']
        if (proof['id'] != i or proof['transactions'] != receipt['output_count']
                or proof['output_sha256'] != receipt['output_sha256']
                or native['journal_sha256'] != ledger['native_evidence']['sha256']
                or native['journal_sha256'] != sha_file(root/'ledger.json')
                or native['committee_sha256'] != sha_file(root/'observer/committee.json')):
            raise ValueError('Autobahn output differs from replay')
        native_cohort_store.prefix_agreement(archive, [i])
        binding.update(output=proof['output_sha256'], committee=native['committee_sha256'])
        # Verified batch digests bind the exact ordered transaction payloads.
        prefix = [fingerprint([b['exact_batch_id'], b['payload_bytes']]) for b in archive.rows(i,'batches')]
    else:
        raise ValueError('unsupported native evidence profile')
    return summarize(protocol, request['nonce'], i, ledger, archive.rows(i,'requests'), prefix,
                     binding=binding, size=cfg['useful_bytes'], count=cfg['counts'][i],
                     warmup_us=(cfg.get('discard_prefix_s', 0)+cfg.get('warmup', 0))*1_000_000)


def native_finish(result, protocol, cfg, nonce, ceremony, reports):
    if protocol == 'mysticeti':
        from mysticeti_evidence import complete
        return complete(result, cfg, nonce, ceremony, reports)
    from baselines import autobahn_threshold as threshold
    states = [result['hosts'][i]['result'] for i in cfg['correct']]
    enabled = cfg.get('threshold_signatures', False)
    key = None
    if enabled:
        for i,state in enumerate(states):
            if state['threshold_metrics']['signer'] != threshold.authority(ceremony[str(i)]['authority']):
                raise ValueError('unexpected threshold metric signer')
        keys = {r['threshold_public_sha256'] for r in ceremony.values()}
        if len(keys) != 1:
            raise ValueError('threshold public keys disagree')
        key, = keys
        result['threshold_public_sha256'] = key
    if protocol == 'simpleit-mempool':
        if enabled:
            from run_simpleit_local import summarize_threshold
            for i, r in enumerate(reports):
                if r['binding']['public'] != key or r['binding']['authority'] != ceremony[str(i)]['authority']:
                    raise ValueError('Simple-IT ceremony mismatch')
            result['threshold_metrics'] = summarize_threshold(
                {str(i):s['threshold_metrics'] for i,s in enumerate(states)},
                dict(nodes=len(states), case='healthy', threshold_public_sha256=key,
                     threshold_lanes_only=cfg['threshold_lanes_only']))
        result['native_output'] = dict(exact_native_prefix_agreement=True, payload_recovery=None)
    else:
        if len({r['binding']['committee'] for r in reports}) != 1:
            raise ValueError('Autobahn committee mismatch')
        proofs = [s['native_output']['proof'] for s in states]
        for proof in proofs:
            threshold.check_proof(proof, key)
        verified = [proof['replicas'][0] for proof in proofs]
        if enabled:
            result['threshold_metrics'] = threshold.summarize(
                {i:s['threshold_metrics'] for i,s in enumerate(states)}, verified, key)
        fast = cfg.get('use_fast_path', True)
        threshold.check_fast_path(verified, fast, result['threshold_metrics']['phases'] if enabled else None)
        result.update(signature_mode=threshold.mode(enabled), native_qc_binds_lane_tip_map=enabled,
                      qc_signer_identities_available=not enabled, use_fast_path=fast,
                      native_output={i:s['native_output'] for i,s in enumerate(states)})
    result['cohort'] = finish(result, reports, protocol, nonce, cfg['counts'],
                              round((cfg['duration']+cfg.get('warmup', 0))*1e6), cfg['useful_bytes'],
                              [s['origin_stages'] for s in states],
                              warmup_us=(cfg.get('discard_prefix_s', 0)+cfg.get('warmup', 0))*1_000_000)


def raptr_report(root, i, verification, config, *, warmup_us=0):
    import run_raptr_sustained as runner
    from cohort_store import sha_file
    directory = root/'replicas'/f'node-{i}'
    final = directory/'final.json'
    body = json.loads(final.read_bytes())['body']
    if (verification.get('verified') is not True or verification.get('signer') != i
            or verification['receipt_sha256'] != sha_file(final)
            or body['configuration_sha256'] != sha_file(root/'config.json')
            or body['id'] != i or body['run_id'] != config['run_id'] or body['status'] != 'completed'):
        raise ValueError('Raptr signer, configuration or replay mismatch')
    runner.native.validate_executor_lifecycle(body, required=True, expected_limits={
        k:config['limits'][k] for k in runner.native.EXECUTOR_LIMITS})
    start = body['epoch_us']
    end = start + config['measurement_duration_ms']*1000
    ledger = dict(window_start_us=start, window_end_us=end, observed_us=body['deadline_us'],
                  collected_us=body['freeze_us'], batch_ready_available=False,
                  batch_ready_precedes_materialization=False)
    prefix, highest = [], 0
    for section in runner.journal(directory/'output.jsonl', max_rows=900_000,
                                  max_bytes=config['limits']['max_journal_bytes']):
        block_round = section['block']['round']
        if type(block_round) is not int or block_round < 0:
            raise ValueError('invalid Raptr output block round')
        highest = max(highest, block_round)
        prefix.append(fingerprint([section['block'], [b['key'] for b in section['batches']]]))
    # Return authenticated progress separately. The controller applies the
    # round-four qualification gate after all replica summaries are available.
    cancelled = 0
    def requests():
        nonlocal cancelled
        for r in runner.journal(directory/'requests.jsonl', max_line=16384):
            cancelled += int(r.get('cancelled_us') is not None)
            yield runner.cohort_request(r, i, ledger)
    workload = config['finite_workload']
    report = summarize('raptr', config['run_id'], i, ledger, requests(), prefix,
                       binding=verification['receipt_sha256'], size=workload['useful_bytes'], count=workload['counts'][i],
                       warmup_us=warmup_us)
    if (any(full_count(report,k) != body['counts'][k] for k in ('scheduled','admitted','completed','rejected'))
            or cancelled != body['counts']['cancelled']):
        raise ValueError('Raptr origin totals differ from signed receipt')
    if 'batch_admission' in body:
        # Bind the counters to the origin and signed final receipt.
        report['batch_admission'] = body['batch_admission']
        del report['sha256']
        report['sha256'] = fingerprint(report)
    runner.bound_files(config, [i], replica_directory=root/'replicas')
    return dict(report=report, traffic=runner.traffic_windows(body, config), counts=body['counts'],
                config_sha256=body['configuration_sha256'], highest_round=highest)

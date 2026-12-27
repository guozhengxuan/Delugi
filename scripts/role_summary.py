"""Operation-weighted local wall times, independent of transaction stage sums.

The sparse wire format matches shared/metrics/src/role_timing.rs. Quantiles are
upper bounds for nearest ranks in the pooled histogram, never averaged ranks.
"""
from collections import Counter, defaultdict

PROPOSER = 'availability_generate'
VOTER = 'proposal_verify'
AC = ('availability_sign', 'availability_verify_share', 'availability_combine',
      'availability_verify_certificate')
COMMON = {VOTER, 'proposal_verify_self', 'proposal_verify_rejected'}
ALLOWED = {
    'delugi': {PROPOSER, VOTER, 'proposal_verify_self'},
    'raptr': COMMON | {PROPOSER, 'availability_generate_rejected'},
    'commit-moonshot': COMMON,
    'simpleit-mempool': COMMON | {PROPOSER, 'proposal_verify_support',
                                  'lane_advance_generate', 'lane_selection_generate',
                                  'lane_vote_queue', 'lane_vote_permit', 'lane_vote_dispatch',
                                  'lane_vote_verify', 'lane_vote_resume', *AC},
    'autobahn': COMMON | {PROPOSER, *AC},
}
for phase in ('availability', 'prepare', 'fast', 'confirm'):
    for operation in ('sign', 'verify_share', 'combine', 'verify_certificate'):
        name = f'{phase}_{operation}'
        for protocol in ('autobahn', 'simpleit-mempool'):
            ALLOWED[protocol].add(name)
            if operation != 'sign':
                ALLOWED[protocol].add(name + '_rejected')
ALLOWED['autobahn-blips'] = ALLOWED['autobahn']
for name in ('qs_bls_sign', 'qs_bls_verify_share', 'consensus_bls_sign',
             'consensus_bls_verify_share', 'consensus_bls_aggregate', 'consensus_bls_aggregate_keys',
             'consensus_bls_verify_aggregate', 'qs_ack_envelope', 'qs_proof_envelope'):
    ALLOWED['raptr'].update((name, name + '_rejected'))
ALLOWED['raptr'].update(('qs_ack_deferred', 'qs_dispatch_queue', 'consensus_dispatch_queue'))


def _uint(n):
    return type(n) is int and 0 <= n < 2**64


def _index(ns):
    shift = max(0, ns.bit_length() - 4)
    return shift * 8 + (ns >> shift)


def _bounds(idx):
    shift = max(0, idx // 8 - 1)
    low = (idx - shift*8) << shift
    return low, low + (1 << shift) - 1


class _Histogram:
    """Maintain exact totals and extrema with at most one counter per timing bin."""
    def __init__(self):
        self.count = self.total = self.maximum = 0
        self.minimum = 2**64
        self.bins = Counter()

    def add(self, ns):
        if not _uint(ns):
            raise ValueError('expected at least one nonnegative elapsed duration')
        self.count += 1
        self.total += ns
        self.minimum = min(self.minimum, ns)
        self.maximum = max(self.maximum, ns)
        self.bins[_index(ns)] += 1

    def encode(self):
        if not self.count:
            raise ValueError('expected at least one nonnegative elapsed duration')
        return [self.count, self.total, self.minimum, self.maximum,
                *(v for pair in sorted(self.bins.items()) for v in pair)]


def encode(samples):
    histogram = _Histogram()
    for ns in samples:
        histogram.add(ns)
    return histogram.encode()


def delugi_spans(trace, start):
    """Use only successful, completed local operations through the frozen trace."""
    stride, width = trace.get('detail_stride', 1), trace.get('detail_width', 1)
    if not (_uint(stride) and _uint(width) and 0 < width <= stride):
        raise ValueError('invalid Delugi span sampling')
    values = defaultdict(_Histogram)
    for event in trace['events']:
        if event['event'] not in ('proposal_verify', 'input_construct'):
            continue
        a, b = event.get('start_us'), event['at_us']
        if not _uint(a) or not _uint(b) or b < a:
            raise ValueError('invalid Delugi operation timing')
        if a < start:
            continue
        if event['event'] == 'proposal_verify':
            path = event.get('detail', {}).get('path')
            if path not in ('ingest', 'assembled'):
                raise ValueError('unknown Delugi verifier path')
            label = VOTER if path == 'ingest' else 'proposal_verify_self'
        else:
            # input_membership has the same endpoints. Never count it again.
            label = PROPOSER
        values[label].add((b-a)*1000)
    return dict(role_timing={k: v.encode() for k, v in values.items()},
                role_sampling=dict(detail_stride=stride, detail_width=width))


def _decode(row):
    if (not isinstance(row, list) or not 6 <= len(row) <= 996 or len(row) % 2
            or not all(map(_uint, row))):
        raise ValueError('invalid role timing histogram')
    count, total, minimum, maximum = row[:4]
    indices, counts = row[4::2], row[5::2]
    if (not all(counts) or indices != sorted(set(indices)) or sum(counts) != count
            or minimum > maximum or _index(minimum) != indices[0] or _index(maximum) != indices[-1]
            or (count == 1 and minimum != maximum)):
        raise ValueError('inconsistent role timing histogram')
    low_sum = high_sum = 0
    for idx, n in zip(indices, counts):
        lo, hi = _bounds(idx)
        low_sum += max(lo, minimum)*n
        high_sum += min(hi, maximum)*n
    # The minimum and maximum must actually occur, even in a single bin.
    low_sum += maximum - max(minimum, _bounds(indices[-1])[0])
    high_sum -= min(maximum, _bounds(indices[0])[1]) - minimum
    if not low_sum <= total <= high_sum:
        raise ValueError('role timing sum incompatible with observed durations')
    return Counter(dict(zip(indices, counts)))


def _pool(rows):
    bins = Counter()
    for row in rows:
        bins.update(_decode(row))
    count = sum(bins.values())
    total = sum(row[1] for row in rows)
    maximum = max(row[3] for row in rows)
    result = dict(observers=len(rows), count=count, total_ns=total, mean_ms=total/count/1e6,
                  min_ns=min(row[2] for row in rows), max_ns=maximum)
    running = 0
    for idx, n in sorted(bins.items()):
        running += n
        for p in (50, 95, 99):
            if running*100 >= count*p:
                result.setdefault(f'p{p}_upper_ms', min(maximum, _bounds(idx)[1])/1e6)
    return result


def aggregate(protocol, reports):
    """Input identity and cohort checks are performed by stage_summary.merge."""
    if not any({'role_timing', 'role_sampling', 'role_timing_window_us',
                'role_timing_unavailable'}.intersection(r) for r in reports):
        return None  # Historical or uninstrumented trial
    autobahn = protocol in ('autobahn', 'autobahn-blips')
    groups, per_replica, windows = defaultdict(list), {}, {}
    stale = []
    sampling = reports[0].get('role_sampling')
    for r in reports:
        if 'role_timing_unavailable' in r:
            if (not autobahn or r['role_timing_unavailable'] != 'stale_snapshot'
                    or {'role_timing', 'role_timing_window_us', 'role_sampling'}.intersection(r)):
                raise ValueError('invalid missing role timing reason')
            stale.append(r['replica'])
            continue
        if 'role_timing' not in r:
            raise ValueError('missing role timing replica')
        timing = r['role_timing']
        if (not isinstance(timing, dict) or protocol not in ALLOWED
                or not timing.keys() <= ALLOWED[protocol] or sampling != r.get('role_sampling')):
            raise ValueError('unexpected role timing operations or sampling')
        per_replica[str(r['replica'])] = {k: _pool([row]) for k, row in timing.items()}
        if 'role_timing_window_us' in r:
            window = r['role_timing_window_us']
            if (not autobahn or not isinstance(window, dict) or set(window) != {'observed', 'deadline'}
                    or not all(map(_uint, window.values())) or not window['deadline']
                    or not 0 <= window['deadline'] - window['observed'] <= min(100_000, window['deadline']//10)):
                raise ValueError('invalid role timing cutoff')
            limit = r.get('role_drain_limit_us', window['deadline'])
            if not _uint(limit) or not 0 <= limit - window['deadline'] <= 5_000_000:
                raise ValueError('invalid adaptive drain timing limit')
            windows[str(r['replica'])] = (dict(window, limit=limit) if 'role_drain_limit_us' in r else window)
        for k, row in timing.items():
            groups[k].append(row)
    if sampling is not None:
        if (protocol != 'delugi' or not isinstance(sampling, dict)
                or set(sampling) != {'detail_stride', 'detail_width'} or not all(map(_uint, sampling.values()))
                or not 0 < sampling['detail_width'] <= sampling['detail_stride']):
            raise ValueError('invalid role timing sampling')
    if (autobahn and len(windows) != len(per_replica)) or len({w.get('limit', w['deadline']) for w in windows.values()}) > 1:
        raise ValueError('partial role timing cutoff coverage')
    sampled = sampling is not None and sampling['detail_width'] < sampling['detail_stride']
    return dict(schema='role-timing-v1', replicas=len(reports), sampling=sampling, windows_us=windows,
                status='stale_snapshot' if stale else ('sampled' if sampled else 'measured'),
                stale_replicas=sorted(stale), per_replica=per_replica,
                operations={} if stale else {k: _pool(rows) for k, rows in groups.items()})

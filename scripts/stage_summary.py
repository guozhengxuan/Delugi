"""Compact origin-local sums. Never mix clocks, multiply rounded means or add percentiles."""
from collections import Counter

COMMON = ('Batch formation', 'Dissemination / inclusion', 'Consensus', 'Output processing')
LEADER = ('Await proposal', 'Consensus', 'Output processing')
RAPTR_OUTPUT = ('Payload retrieval / validation', 'Contiguous output wait',
                'Output consumer wait', 'Application acceptance')
COUNTS = ('scheduled', 'admitted', 'completed', 'covered')
SCHEMA = 'origin-stages-v1'


def _uint(n):
    return type(n) is int and 0 <= n < 2**64


class OriginStages:
    """Call add once per scheduled local request, after deduplication and output checks."""
    def __init__(self, protocol, replica, run_id, names=COMMON, *, output_names=None):
        if (not _uint(replica) or not all(isinstance(x, str) and x for x in (protocol, run_id))
                or tuple(names) not in (COMMON, LEADER)):
            raise ValueError('invalid stage identity or boundaries')
        self.protocol, self.replica, self.run_id = protocol, replica, run_id
        self.sums = dict.fromkeys(names, 0)
        if output_names is not None and (protocol != 'raptr' or tuple(output_names) != RAPTR_OUTPUT):
            raise ValueError('unexpected detailed output boundaries')
        self.output = dict.fromkeys(output_names, 0) if output_names is not None else None
        self.count = Counter()
        self.excluded = Counter()
        self.total = 0

    def add_intervals(self, admitted_us, output_us, intervals):
        """Project contiguous, finer-grained intervals onto the common four bars."""
        if len(intervals) < 4 or sum(intervals) != output_us-admitted_us or min(intervals) < 0:
            raise ValueError('fine-grained stages differ from covered endpoint')
        if self.output is not None:
            if len(intervals) != 3 + len(self.output) or not all(map(_uint, intervals)):
                raise ValueError('invalid Raptr output boundaries')
            for name, duration in zip(self.output, intervals[3:]):
                self.output[name] += duration
        self.add(admitted_us, output_us, [admitted_us+sum(intervals[:i]) for i in range(1, 4)])

    def add(self, admitted_us, output_us, boundaries, *, reason=None):
        self.count['scheduled'] += 1
        if admitted_us is None:
            if output_us is not None:
                raise ValueError('output without admission')
            self.excluded['unadmitted'] += 1
            return
        self.count['admitted'] += 1
        if output_us is None:
            self.excluded['unfinished'] += 1
            return
        self.count['completed'] += 1
        if reason:
            self.excluded[reason] += 1
            return
        points = [admitted_us, *boundaries, output_us]
        if len(points) != len(self.sums)+1 or None in points:
            self.excluded['missing_boundary'] += 1
            return
        if not all(map(_uint, points)) or any(a > b for a, b in zip(points, points[1:])):
            self.excluded['nonsequential_local_boundaries'] += 1
            return
        for name, a, b in zip(self.sums, points, points[1:]):
            self.sums[name] += b-a
        self.total += output_us-admitted_us
        self.count['covered'] += 1

    def report(self):
        return dict(schema=SCHEMA, protocol=self.protocol, replica=self.replica, run_id=self.run_id,
                    **{k: self.count[k] for k in COUNTS}, excluded=dict(self.excluded),
                    **({'output_sums_us': dict(self.output)} if self.output is not None else {}),
                    stages=[dict(stage=k, sum_us=v) for k, v in self.sums.items()], total_us=self.total)


def merge(reports, protocol, run_id, replicas, *, expected=None):
    """Require the exact signer population, including origins that scheduled nothing."""
    names = LEADER if 'moonshot' in protocol else COMMON
    counts, excluded, sums = Counter(), Counter(), Counter()
    output = Counter()
    remaining = set(replicas)
    if (not remaining or len(remaining) != len(replicas) or not all(map(_uint, remaining))
            or not isinstance(run_id, str) or not run_id or not isinstance(reports, list)):
        raise ValueError('invalid stage population or run')
    for r in reports:
        if (r.get('schema') != SCHEMA or not _uint(r['replica']) or r['replica'] not in remaining
                or r['protocol'] != protocol or r['run_id'] != run_id
                or tuple(s['stage'] for s in r['stages']) != names):
            raise ValueError('stage identity, origin or boundaries differ')
        remaining.remove(r['replica'])
        c = [r[k] for k in COUNTS]
        ex = r['excluded']
        if (not all(map(_uint, c)) or c != sorted(c, reverse=True)
                or not isinstance(ex, dict) or not all(isinstance(k, str) and k for k in ex)
                or not all(map(_uint, ex.values())) or sum(ex.values()) != c[0]-c[3]
                or ex.get('unadmitted', 0) != c[0]-c[1] or ex.get('unfinished', 0) != c[1]-c[2]):
            raise ValueError('inconsistent latency stage coverage')
        values = [s['sum_us'] for s in r['stages']]
        if (not all(map(_uint, values)) or not _uint(r['total_us']) or sum(values) != r['total_us']
                or (not c[-1] and r['total_us'])):
            raise ValueError('stage sums differ from covered endpoint')
        if 'output_sums_us' in r:
            parts = r['output_sums_us']
            if (protocol != 'raptr' or not isinstance(parts, dict) or set(parts) != set(RAPTR_OUTPUT)
                    or not all(map(_uint, parts.values())) or sum(parts.values()) != values[-1]):
                raise ValueError('Raptr output sums differ from verified output interval')
            output.update(parts)
        counts.update(dict(zip(COUNTS, c)))
        sums.update(dict(zip(names, values)))
        excluded.update(ex)
    if remaining:
        raise ValueError('missing latency stage origins')
    blocks = {}
    # Older signed rows lack a selection boundary. An observer with no
    # proposer turns can still supply a zero count in such a replay.
    available = [r['proposer_block_commit'] for r in reports if 'proposer_block_commit' in r]
    if available and len(available) != len(reports):
        if any(e != dict(blocks=0, sum_us=0) for e in available):
            raise ValueError('incomplete Moonshot proposers')
    elif available:
        if protocol != 'commit-moonshot':
            raise ValueError('unexpected proposer timings')
        entries = [r['proposer_block_commit'] for r in reports]
        if any(not isinstance(e,dict) or not _uint(e.get('blocks')) or not _uint(e.get('sum_us'))
               or (not e['blocks'] and e['sum_us']) for e in entries):
            raise ValueError('invalid Moonshot block timings')
        count = sum(e['blocks'] for e in entries)
        total = sum(e['sum_us'] for e in entries)
        blocks['proposer_block_commit'] = dict(blocks=count, sum_us=total,
            mean_ms=total/count/1000 if count else None,
            endpoint='Proposer first signed block during measurement to its own verified commit, including empty committed blocks')
    if output and any('output_sums_us' not in r for r in reports):
        raise ValueError('incomplete Raptr output stage coverage')
    if expected is not None and any(counts[k] != expected[k] for k in COUNTS[:3]):
        raise ValueError('stage population differs from verified cohort')
    if expected is not None and 'origins' in expected:
        by_origin = {row['origin']: row for row in expected['origins']}
        if len(by_origin) != len(expected['origins']) or set(by_origin) != set(replicas):
            raise ValueError('stage origins differ from verified cohort')
        for r in reports:
            if any(by_origin[r['replica']][k] != r[k] for k in COUNTS[:3]):
                raise ValueError('stage counts differ from verified origin')
    def mean(x):
        return x / counts['covered'] / 1000 if counts['covered'] else None
    from role_summary import aggregate
    roles = aggregate(protocol, reports)
    return dict(**counts, **blocks, excluded=dict(excluded), total_us=sum(sums.values()),
                **({'output_stages': [dict(stage=k, sum_us=output[k], mean_ms=mean(output[k]))
                                      for k in RAPTR_OUTPUT]} if output else {}),
                **({'role_timing': roles} if roles is not None else {}),
                mean_ms=mean(sum(sums.values())), replicas=len(reports),
                stages=[dict(stage=k, sum_us=sums[k], mean_ms=mean(sums[k])) for k in names])


def trial_summary(result, protocol, nodes, effective):
    if 'origin_stages' not in result:
        return None
    cohort = result.get('reduction', result)['cohort']
    run_id = result['stage_run_id']
    if 'nonce' in result and run_id != result['nonce'] * (2 if protocol == 'raptr' else 1):
        raise ValueError('stage report and remote trial nonce differ')
    excluded = effective.get('faulty_identities', [])
    # Raptr's missing-payload target still verifies and exports a zero-input
    # observer ledger. Its permanently stopped leader has no such ledger.
    if protocol == 'raptr' and excluded == [0]:
        excluded = []
    origins = sorted(set(range(nodes)) - set(excluded))
    return merge(result['origin_stages'], protocol, run_id, origins, expected=cohort)

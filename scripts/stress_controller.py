#!/usr/bin/env python3
"""Offline controller stress. Synthetic authenticated-row *shape* only.

No network, keys, native agreement, or signature generation. Use the production
origin reducer and exact pooled latency/censoring path. Rows are generated
lazily at their scheduled logical timestamps, without wall-clock pacing.
"""
import argparse
from concurrent.futures import ProcessPoolExecutor
import json
import os
from pathlib import Path
import resource
import sys
import time

from evidence_progress import limits
from replica_evidence import finish, summarize

PROTOCOLS = ('delugi', 'raptr', 'autobahn', 'commit-moonshot', 'simpleit-mempool', 'mysticeti-c')


def exercise(job):
    protocol, nodes, rate, warmup, duration, size = job
    started = time.monotonic()
    total = rate * (warmup + duration)
    end = (warmup + duration) * 1_000_000
    first = warmup * rate
    counts = [(total + nodes - 1 - i) // nodes for i in range(nodes)]
    run = f'synthetic-{protocol}-{nodes}-{rate}'
    ledger = dict(window_start_us=0, window_end_us=end, observed_us=end+5_000_000)
    reports = []
    expected = [0, 0, 0, 0]

    def generate(origin):
        for seq, pos in enumerate(range(origin, total, nodes)):
            s = pos * 1_000_000 // rate
            row = dict(origin=origin, sequence=seq, id=str(pos), useful_bytes=size, scheduled_us=s)
            # Distinct missing populations, also present during warmup.
            if pos % 997 == 0:
                row['rejected_us'] = s
                expected[0] += int(pos >= first)
            else:
                row['admitted_us'] = s
                row['batch_ready_us'] = s + 100
                if pos % 431 == 0:
                    expected[1] += int(pos >= first)
                else:
                    d = s + 125_000 + (pos * 7919) % 1_000_003
                    row['materialized_us'] = d
                    if d < end:
                        expected[2] += int(pos >= first)
                        expected[3] += int(pos < first and d >= warmup * 1_000_000)
            yield row

    for i, count in enumerate(counts):
        reports.append(summarize(protocol, run, i, ledger, generate(i), ['synthetic-prefix'],
                                 binding=run, size=size, count=count, warmup_us=warmup*1_000_000))
    reduced = time.monotonic()
    result = {}
    cohort = finish(result, reports, protocol, run, counts, end, size, warmup_us=warmup*1_000_000)
    actual = [cohort['unadmitted'], cohort['admitted_unfinished'], cohort['window']['completion_count'],
              cohort.get('warmup', {}).get('outputs_during_measurement', 0)]
    if (actual != expected or cohort['scheduled'] != rate*duration
            or cohort['completed'] != rate*duration-sum(expected[:2])
            or cohort['window']['offered_tps'] != rate):
        raise ValueError(f'{run} population mismatch {actual} vs {expected}')
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return dict(protocol=protocol, offered_tps=rate, input_rows=sum(counts),
                measured=cohort['scheduled'], rejected=actual[0], admitted_unfinished=actual[1],
                within_window=actual[2], excluded_carry_over=actual[3],
                evidence_bytes=result['replica_evidence_bytes'], policy=limits(total),
                reduce_s=round(reduced-started, 3), pool_s=round(time.monotonic()-reduced, 3),
                worker_peak_mib=round(rss / (1048576 if sys.platform == 'darwin' else 1024), 2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rates', default='75000,100000,150000,200000,500000')
    parser.add_argument('--nodes', type=int, default=31)
    parser.add_argument('--warmup', type=int, default=15)
    parser.add_argument('--duration', type=int, default=30)
    parser.add_argument('--tx-size', type=int, default=25)
    parser.add_argument('--workers', type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    rates = [int(s) for s in args.rates.split(',')]
    if (not 1 <= args.nodes <= 100 or not 0 <= args.warmup < 60
            or not 1 <= args.duration <= 60-args.warmup or not 1 <= args.tx_size
            or not 1 <= args.workers <= 12 or not all(1 <= r <= 500_000 for r in rates)):
        parser.error('invalid finite workload or worker count')
    jobs = [(p, args.nodes, r, args.warmup, args.duration, args.tx_size) for r in rates for p in PROTOCOLS]
    with args.output.open('x') as stream, ProcessPoolExecutor(args.workers) as pool:
        for result in pool.map(exercise, jobs):
            print(json.dumps(dict(kind='synthetic-controller-only', nodes=args.nodes, tx_size=args.tx_size,
                                  warmup_s=args.warmup, duration_s=args.duration, **result)),
                  file=stream, flush=True)


if __name__ == '__main__':
    main()

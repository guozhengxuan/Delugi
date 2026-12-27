"""Deadlines for replay of a *frozen* load, separate from consensus timers.

Use the full committee workload. A validator can verify every output, even
though only its own admissions contribute to the pooled origin statistics.
The fleet lease and budget watchdog can always terminate work earlier.
"""
from __future__ import annotations

MIN_REPLAY_S = 600
MAX_REPLAY_S = 3300
ROWS_PER_SECOND = 3750
RPC_GRACE_S = 30
# The ledger writer and verifier run sequentially under one supervisor.
FINALIZE_S = 120


def evidence_timeout_s(rows):
    if type(rows) is not int or rows < 0:
        raise ValueError('invalid finite evidence population')
    return min(MAX_REPLAY_S, max(MIN_REPLAY_S, (rows + ROWS_PER_SECOND - 1) // ROWS_PER_SECOND))


def population(settings):
    """Read the existing exact per-origin finite allocation, including warmup."""
    counts = settings.get('counts')
    if counts is None:
        counts = settings.get('allocation', {}).get('counts')
    if counts is None:
        counts = settings.get('finite_workload', {}).get('counts')
    if counts is None and 'rates' in settings:
        # Legacy observers used per-origin integer rates and whole seconds.
        rates = settings['rates']
        seconds = settings['duration'] + settings.get('warmup', 0)
        if (isinstance(rates, list) and rates and type(seconds) is int and seconds > 0
                and all(type(r) is int and r >= 0 for r in rates)):
            return sum(rates) * seconds
    if (not isinstance(counts, (list, tuple)) or not counts
            or any(type(n) is not int or n < 0 for n in counts)):
        raise ValueError('invalid finite evidence allocation')
    return sum(counts)


def replay_seconds(settings):
    return evidence_timeout_s(population(settings))


def limits(rows):
    """Envelope for sequential local checks followed by a compact RPC reply."""
    replay = evidence_timeout_s(rows)
    return dict(rows=rows, replay_s=replay, rpc_s=replay + RPC_GRACE_S,
                finalize_s=max(FINALIZE_S, replay // 5),
                supervisor_tail_s=replay + max(FINALIZE_S, replay // 5) + RPC_GRACE_S)

#!/usr/bin/env python3
"""Check the Appendix D outputs against the raw event logs and run manifest."""
import argparse
from collections import defaultdict
import csv
import hashlib
import json
from pathlib import Path


def check(ok, message):
    if not ok:
        raise ValueError(message)


def rows(path):
    with path.open(newline='') as stream:
        yield from csv.DictReader(stream)


def events(path):
    times = {}
    identities = defaultdict(set)
    digests = defaultdict(set)
    for row in rows(path):
        tag, slot, signer = row['event'], int(row['round']), int(row['replica'])
        if tag not in {'admission', 'direct', 'release', 'no_vote_skip', 'VOTE', 'NO-VOTE',
                       'PROPOSE', 'PROG', 'mute_expiry', 'equivocation_exclusion'}:
            continue
        check(int(row['leader']) == (slot - 1) % 31, 'wrong leader')
        key = tag, slot, signer
        check(key not in times, f'duplicate event {key}')
        times[key] = int(row['ms'])
        identities[tag, slot].add(signer)
        if row['digest']:
            digests[slot].add(row['digest'])
    check(all(len(ds) == 1 for ds in digests.values()), 'conflicting observed digest')
    return times, identities


def validate_variant(directory, lag):
    j = 32
    target = directory / f'lag-{lag}'
    times, ids = events(target / 'silence.csv')
    check(not ids['PROPOSE', j] and 0 not in ids['PROG', j + 1], 'leader was not silent')
    check(not ids['VOTE', j], 'silent round has votes')
    check(ids['NO-VOTE', j] == set(range(1, 31)), 'missing promises')
    commits, counts, delays = [], [], set()
    for observer in range(1, 31):
        entry = times['admission', j, observer]
        release = times['release', j + 1, observer]
        delays.add(release - entry)
        check(times['mute_expiry', j, observer] < release, 'mute clock did not fire first')
        check(times['no_vote_skip', j, observer] == release, 'wrong release proof')
        count = 0
        for i in range(1, lag):
            t = times['direct', j + i, observer]
            count += int(t < release)
            commits.append((lag, observer, i, t - entry, release - entry, int(t < release)))
        counts.append(count)
    check(len(set(counts)) == len(delays) == 1, 'observers disagree in uniform schedule')
    _, ids = events(target / 'distance.csv')
    bad = {(k * lag) % 31 for k in range(10)}
    good = set(range(31)) - bad
    check(len(good) == 21 and ids['PROPOSE', j] == {0}, 'bad selective fault set')
    check(ids['VOTE', j] == set(sorted(good)[:11]), 'unexpected selective votes')
    check(not ids['no_vote_skip', j] and not ids['equivocation_exclusion', j],
          'the first gap must not have a shortcut')
    check(not ids['direct', j], 'the first gap cannot commit')
    # Independent walk along the first eligible anchor, then scan over skipped
    # candidates. Every correct position in the fully observed interval commits.
    scan, distances = [], []
    for observer in sorted(good):
        last = max(r for (kind, r), who in ids.items() if kind == 'direct' and observer in who)
        first = None
        for h in range(j, last + 1):
            decided = {}
            for r in range(h, j - 1, -1):
                direct = observer in ids['direct', r]
                check(direct == ((r-1) % 31 not in bad), 'unexpected direct commit coverage')
                if direct:
                    decided[r] = 'commit'
                    continue
                candidate = r + lag
                while decided.get(candidate) == 'skip':
                    candidate += 1
                decided[r] = 'skip' if decided.get(candidate) == 'commit' else 'undecided'
            scan.append((lag, observer, j, h, decided[j]))
            if first is None and decided[j] == 'skip':
                first = h - j
        check(first is not None, 'unresolved mature snapshot')
        distances.append(first)
    check(max(distances) == lag * 10, 'distance did not attain the tight bound')
    return commits, scan, (lag, 31, 10, lag - 1, counts[0], delays.pop(), max(distances), lag * 10)


def verify(directory):
    data = json.loads((directory/'manifest.json').read_text())
    check(data['lags'] == [3, 11, 16, 17, 21], 'unexpected committee sweep')
    for name, expected in data['outputs'].items():
        path = (directory / name).resolve()
        check(path.is_relative_to(directory.resolve()), 'invalid artifact path')
        with path.open('rb') as f:
            check(hashlib.file_digest(f, 'sha256').hexdigest() == expected, f'changed {name}')
    for p in (directory / 'stock').iterdir():
        check(data['outputs'][f'stock/{p.name}'] == data['outputs'][f'lag-3/{p.name}'],
              f'unmatched stock run {p.name}')
    configurations, commits, scan, summary = set(), [], [], []
    for lag in data['lags']:
        profile = (directory / f'lag-{lag}/silence.profile').read_text()
        configurations.add(profile.split()[0])
        c, s, row = validate_variant(directory, lag)
        commits.extend(c)
        scan.extend(s)
        summary.append(row)
    check(len(configurations) == len(data['lags']), 'signing contexts not distinct')
    for name, expected in [('commits', commits), ('scan', scan), ('summary', summary)]:
        actual = [tuple(row.values()) for row in rows(directory / f'{name}.csv')]
        check(actual == [tuple(map(str, row)) for row in expected], f'{name} disagrees with events')
    print(f'Validated {len(summary)} lags, {len(commits)} commit observations and {len(scan)} scan horizons.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    verify(parser.parse_args().directory)

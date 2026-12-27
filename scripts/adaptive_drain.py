"""All-origin drain barrier over the existing authenticated control plane.

Each observer owns a fresh trial directory. A marker is monotone because it
is written only after the admission gate closes. A missing vote cannot cut
short any other validator's observation window. Timeouts stay host-local.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import time

PROTOCOLS = {'delugi', 'raptr', 'simpleit-mempool', 'commit-moonshot', 'autobahn', 'mysticeti-c'}


def enabled(protocol, case, seconds):
    return protocol in PROTOCOLS and case == 'healthy' and seconds == 5


def ready(directory):
    return (Path(directory) / 'drain.ready').is_file()


def release(directory):
    if not ready(directory):
        raise ValueError('missing local drain vote')
    (Path(directory) / 'drain.release').touch(exist_ok=False)


def poll(directories):
    if directories and all(map(ready, directories)):
        for path in directories:
            release(path)
        return True
    return False


def local(directories, timeout):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if poll(directories):
            return True
        if any((Path(p) / 'final.json').exists() for p in directories):
            break
        time.sleep(.01)
    return False


# Use one long-running wait per host, independent of wall clock alignment.
_WAIT = """
from pathlib import Path
import sys, time
d = Path(sys.argv[1])
end = time.monotonic() + float(sys.argv[2])
while time.monotonic() < end:
    if (d/'drain.ready').is_file():
        print('ready')
        break
    if (d/'final.json').exists() or (d/'drain.closed').exists():
        break
    time.sleep(.01)
"""
_RELEASE = """
from pathlib import Path
import sys
d = Path(sys.argv[1])
if not (d/'drain.ready').is_file():
    raise ValueError('missing local drain vote')
(d/'drain.release').touch(exist_ok=False)
"""


def remote(connections, directories, timeout):
    if not connections or set(connections) != set(directories):
        raise ValueError('drain barrier requires the full active committee')
    def command(i, script):
        c = connections[i]
        return c.command([c.python(), '-B', '-c', script, str(directories[i]), str(timeout)],
                         capture_output=True, text=True, timeout=timeout+5 if script == _WAIT else 5).stdout.strip()
    record = {'max_us': 5_000_000, 'ready': [], 'release_sent': [], 'errors': {}}
    with ThreadPoolExecutor(max_workers=len(connections)) as pool:
        for script, key in ((_WAIT, 'ready'), (_RELEASE, 'release_sent')):
            futures = {i: pool.submit(command, i, script) for i in connections}
            for i, job in futures.items():
                try:
                    answer = job.result()
                    if script == _RELEASE or answer == 'ready':
                        record[key].append(i)
                except Exception as error:
                    record['errors'][i] = type(error).__name__
            if len(record[key]) != len(connections):
                break
    return record

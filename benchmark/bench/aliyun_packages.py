"""Install Aliyun overlay dependencies, retaining bounded per-host diagnostics."""
import hashlib
import re
import subprocess
import time

import alibaba_deployment as cloud
from . import fleet_python


# Sleep between attempts. APT also waits up to 120 s for the dpkg lock.
# Only the failed phase repeats. Both phases share the original SSH deadline.
_BACKOFF = {'update': (3, 6, 12, 24, 30, 30), 'install': (5,)}
_LOCKS = {
    'update': ('/var/lib/apt/lists/lock',),
    'install': ('/var/lib/dpkg/lock-frontend', '/var/lib/dpkg/lock',
                '/var/cache/apt/archives/lock'),
}
# The controller retains only classified diagnostics. Raw stderr can contain
# repository URLs, credentials, host addresses and SSH client arguments.
_CAUSES = (
    ('repository_authentication', ('NO_PUBKEY', 'EXPKEYSIG', 'not signed', 'signature verification',
                                   'signatures couldn', 'not authenticated', 'certificate verification')),
    ('permission_denied', ('permission denied', 'operation not permitted')),
    ('storage_full', ('no space left',)),
    ('repository_unavailable', ('failed to fetch', 'could not resolve', 'temporary failure resolving')),
    ('package_unavailable', ('unable to locate package', 'no installation candidate')),
    ('dpkg_interrupted', ('dpkg was interrupted',)),
    ('dependency_error', ('unmet dependencies', 'held broken packages')),
)


def diagnose(phase, code, stderr):
    """Only a known APT lock conflict, without any other errors, permits a retry."""
    if code == 0:
        return 'ok', None
    if code == 255:
        return 'ssh_error', None
    text = stderr.decode('utf-8', 'replace').strip()
    lower = text.lower()
    for cause, phrases in _CAUSES:
        if any(word.lower() in lower for word in phrases):
            return cause, None
    if code == 100 and text and len(stderr) <= 4096:
        for lock in _LOCKS[phase]:
            busy = re.compile(r'E: Could not get lock ' + re.escape(lock) +
                              r'\. It is held by process [0-9]+(?: \([^()\r\n]{1,64}\))?')
            # APT 2.8 may emit only this final line after waiting for dpkg.
            frontend = 'E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?'
            proof = False
            for line in text.splitlines():
                if busy.fullmatch(line) or (lock == '/var/lib/dpkg/lock-frontend' and line == frontend):
                    proof = True
                elif line == 'E: Unable to lock directory ' + lock.removesuffix('lock'):
                    continue
                else:
                    break
            else:
                if proof:
                    return 'package_lock', lock
    return 'unclassified_error', None


def install(connection, host, directory, *, align, timeout, cancelled=None):
    replica = host['replica']
    path = directory/'package-install'/f'{replica}.json'
    mode = 'align' if align else 'network'
    started = time.monotonic()
    deadline = started + timeout
    attempts = []
    record = dict(replica=replica, mode=mode, attempts=attempts, status='running')

    def save(status):
        record.update(status=status, elapsed_ms=round((time.monotonic()-started)*1000))
        cloud.save(path, record)

    def fail(reason):
        record['reason'] = reason
        save('failed')
        raise RuntimeError(f'APT {phase} on replica {replica}: {reason}, see package-install/{replica}.json') from None

    for phase, delays in _BACKOFF.items():
        for number, delay in enumerate((*delays, None), start=1):
            if cancelled is not None and cancelled.is_set():
                fail('cancelled')
            attempt = dict(phase=phase, number=number)
            attempts.append(attempt)
            save('running')
            begin = time.monotonic()
            if begin >= deadline:
                fail('deadline')
            try:
                result = connection.command(
                    [host['python_executable'], '-c', fleet_python.INSTALL, mode, phase],
                    capture_output=True, check=False, timeout=deadline-begin)
            except (subprocess.SubprocessError, OSError) as exc:
                attempt.update(elapsed_ms=round((time.monotonic()-begin)*1000))
                fail('timeout' if isinstance(exc, subprocess.TimeoutExpired) else 'connection_error')
            cause, lock = diagnose(phase, result.returncode, result.stderr)
            attempt.update(code=result.returncode, cause=cause,
                           elapsed_ms=round((time.monotonic()-begin)*1000))
            if result.stderr:
                attempt.update(stderr_bytes=len(result.stderr),
                               stderr_sha256=hashlib.sha256(result.stderr).hexdigest())
            if lock:
                attempt['lock'] = lock
            if time.monotonic() >= deadline:
                fail('deadline')
            if cause == 'ok':
                break
            if not lock or delay is None:
                fail(cause)
            if time.monotonic() + delay >= deadline:
                fail('deadline')
            attempt['retry_after_s'] = delay
            save('waiting')
            if cancelled is None:
                time.sleep(delay)
            elif cancelled.wait(delay):
                fail('cancelled')
    save('completed')

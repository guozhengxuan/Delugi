"""Check the Ubuntu supervisor runtime on fresh pooled monitored fleets."""
import json
from pathlib import Path
import re

from .config import read
import alibaba_deployment as cloud
import deployment_prepare as prep


# Let apt finish the versioned interpreter and stdlib updates along with
# network dependencies. Do not disable OS updates or change the Python minor.
INSTALL = """import os, subprocess, sys
if 'gcp' in sys.argv[2:]:
    raise ValueError('GCP requires the approved offline package archive')
env = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
packages = ['wireguard-tools', 'iputils-ping', 'iproute2', 'libssl3']
env['LC_ALL'] = 'C'
if sys.argv[1] == 'align':
    python = 'python%d.%d' % sys.version_info[:2]
    packages.extend([python, python + '-minimal', 'lib' + python + '-stdlib', 'lib' + python + '-minimal'])
elif sys.argv[1] != 'network':
    raise ValueError('unknown installation profile')
if sys.argv[2:] == ['update']:
    args = ['-o', 'APT::Update::Error-Mode=any', 'update']
elif sys.argv[2:] == ['install']:
    args = ['-o', 'DPkg::Lock::Timeout=120', 'install', '-y', '--no-install-recommends', *packages]
else:
    raise ValueError('expected exactly one package phase')
# Preserve APT's status through SSH. Keep its output off the control stream.
sys.exit(subprocess.call(['apt-get', *args], env=env, stdout=subprocess.DEVNULL))
"""

PROBE = Path(__file__).with_name('python_snapshot.py').read_text()


def requires_alignment(nodes, plans):
    """Use the same policy when installing the overlay and checking the WAN."""
    if nodes not in cloud.POOLED_LAYOUTS:
        return False
    policies = [p.get('monitored_budget') for p in plans]
    if not any(policy is not None for policy in policies):
        return False
    if any(not cloud.pooled_policy(policy, nodes) or policy != policies[0] for policy in policies):
        raise ValueError('inconsistent monitored Python policy across regions')
    return True


def verify(hosts, directory, nonce, *, nodes, recheck=False, unprivileged=False):
    from common_sustained_remote import all_ok

    if not re.fullmatch('[0-9a-f]{32}', nonce):
        raise ValueError('invalid testbed Python nonce')
    # A partial 50-host fleet must never pass as a complete 31-host fleet.
    allowed = range(4, 51) if unprivileged else cloud.POOLED_LAYOUTS
    if (nodes not in allowed or len(hosts) != nodes
            or any(type(h.get('replica')) is not int for h in hosts)
            or {h['replica'] for h in hosts} != set(range(nodes))):
        raise ValueError('incomplete monitored Python fleet')
    prefix = ('/tmp' if unprivileged else '/opt') + '/delugi-python-' + nonce
    binary = prefix + '/bin/python3'
    initial = directory / 'python-installed.json'
    previous = read(initial) if recheck else None

    def inspect(host):
        connection = prep.Connection(host)
        def run(python, action):
            result = connection.command([python, '-I', '-B', '-c', PROBE, action, prefix],
                                        capture_output=True, text=True, timeout=30)
            return json.loads(result.stdout)
        if recheck:
            if host['python_executable'] != binary:
                raise ValueError('private Python missing from inventory')
            expected = previous[str(host['replica'])]
        else:
            expected = run(host['python_executable'], 'create')
        actual = run(binary, 'inspect')
        # Package revision belongs to the snapshot, even if apt has moved on.
        actual['package'] = expected['package']
        if not recheck and actual != expected:
            raise RuntimeError('private Python differs from its installation receipt')
        return actual

    rows = all_ok(hosts, inspect, 'Ubuntu Python runtime check')
    cloud.save(directory / 'python-before-wan.json' if recheck else initial, rows)
    if set(rows) != set(range(nodes)):
        raise ValueError('missing Python runtime receipts')
    ref = rows[0]
    if (set(ref) != {'path', 'package', 'sha256', 'stdlib_sha256'}
            or not ref['package'] or ref['path'] != binary
            or not all(re.fullmatch('[0-9a-f]{64}', ref[k]) for k in ('sha256', 'stdlib_sha256'))):
        raise ValueError('invalid Python runtime receipt')
    if any(row != ref for row in rows.values()):
        raise RuntimeError('mixed Python runtimes across the monitored fleet')
    if recheck and previous != {str(i): row for i, row in rows.items()}:
        raise RuntimeError('Python runtime changed before WAN qualification')
    if not recheck:
        # Publish only after the whole fleet agrees. The physical NIC monitor
        # retains its independent, already-authenticated boot connections.
        for host in hosts:
            host['python_executable'] = binary

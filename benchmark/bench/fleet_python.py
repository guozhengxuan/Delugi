"""Check the Ubuntu supervisor runtime on fresh monitored 50-host fleets."""
import json
import re

import alibaba_deployment as cloud
import deployment_prepare as prep
from .config import read


# Let apt finish the versioned interpreter and stdlib updates along with
# network dependencies. Do not disable OS updates or change the Python minor.
INSTALL = """import os, subprocess, sys
env = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
packages = ['wireguard-tools', 'iputils-ping', 'iproute2', 'libssl3']
options = []
if sys.argv[1] == 'align':
    python = 'python%d.%d' % sys.version_info[:2]
    packages.extend([python, python + '-minimal', 'lib' + python + '-stdlib', 'lib' + python + '-minimal'])
    options = ['-o', 'DPkg::Lock::Timeout=60']
subprocess.run(['apt-get', 'update'], env=env, check=True, stdout=subprocess.DEVNULL)
subprocess.run(['apt-get', *options, 'install', '-y',
                '--no-install-recommends', *packages], env=env, check=True, stdout=subprocess.DEVNULL)
"""

# Use a fresh process after apt. A running interpreter can still refer to
# the previous inode even if the package manager has replaced its path.
PROBE = """import hashlib, json, os, subprocess, sys
from pathlib import Path
exe = Path(sys.executable).resolve(strict=True)
python = 'python%d.%d' % sys.version_info[:2]
version = subprocess.check_output(['dpkg-query', '-W', '-f=${Version}', python + '-minimal'], text=True)
with open(exe, 'rb') as f:
    digest = hashlib.file_digest(f, 'sha256').hexdigest()
    if not all(os.path.samestat(os.fstat(f.fileno()), os.stat(path))
               for path in ('/proc/self/exe', sys.executable)):
        raise RuntimeError('Python changed during interpreter check')
print(json.dumps(dict(path=str(exe), package=version, sha256=digest)))
"""


def verify(hosts, directory, *, recheck=False):
    from common_sustained_remote import all_ok

    def inspect(host):
        result = prep.Connection(host).command(
            [host['python_executable'], '-I', '-B', '-c', PROBE],
            capture_output=True, text=True, timeout=30)
        return json.loads(result.stdout)

    rows = all_ok(hosts, inspect, 'Ubuntu Python runtime check')
    initial = directory / 'python-installed.json'
    cloud.save(directory / 'python-before-wan.json' if recheck else initial, rows)
    if set(rows) != set(range(50)):
        raise ValueError('missing Python runtime receipts')
    ref = rows[0]
    if (not isinstance(ref, dict) or set(ref) != {'path', 'package', 'sha256'}
            or not ref['package'] or not ref['path'].startswith('/')
            or not re.fullmatch('[0-9a-f]{64}', ref['sha256'])):
        raise ValueError('invalid Python runtime receipt')
    if any(row != ref for row in rows.values()):
        raise RuntimeError('mixed Python runtimes across the monitored fleet')
    if recheck and read(initial) != {str(i): row for i, row in rows.items()}:
        raise RuntimeError('Python runtime changed before WAN qualification')

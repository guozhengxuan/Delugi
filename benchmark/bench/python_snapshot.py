"""Standalone Ubuntu helper, sent over SSH for a single disposable testbed."""
import encodings
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


MINOR = 'python%d.%d' % sys.version_info[:2]


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def library_digest(root):
    # CPython generates host-specific caches on normal worker invocations.
    files = {}
    for path in root.rglob('*'):
        if '__pycache__' in path.parts or path.suffix in ('.pyc', '.pyo'):
            continue
        if path.is_symlink():
            raise ValueError('linked file in private Python library')
        if path.is_file():
            files[path.relative_to(root).as_posix()] = digest(path)
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def revision():
    packages = [MINOR, MINOR + '-minimal', 'lib' + MINOR + '-stdlib', 'lib' + MINOR + '-minimal']
    rows = subprocess.check_output(
        ['dpkg-query', '-W', '-f=${db:Status-Status} ${Version}\\n', *packages],
        text=True).splitlines()
    if len(rows) != len(packages) or len(set(rows)) != 1 or not rows[0].startswith('installed '):
        raise RuntimeError('Ubuntu Python packages are changing or inconsistent')
    return rows[0].split()[1]


def create(prefix):
    source = Path(sys.executable).resolve(strict=True)
    if source != Path('/usr/bin') / MINOR or not source.samefile('/proc/self/exe'):
        raise RuntimeError('expected the running Ubuntu interpreter')
    version = revision()
    prefix.mkdir(mode=0o700, exist_ok=False)
    (prefix / 'bin').mkdir()
    binary = prefix / 'bin/python3'
    shutil.copyfile(source, binary)
    binary.chmod(0o500)
    # Copy the actual files, including compiled extensions, never a venv
    # pointing back at apt's executable or the system standard library.
    library = prefix / 'lib' / MINOR
    shutil.copytree(Path('/usr/lib') / MINOR, library,
                    ignore=shutil.ignore_patterns('__pycache__', '*.pyc', '*.pyo'))
    checksum = digest(Path('/proc/self/exe'))
    if (not source.samefile('/proc/self/exe') or digest(binary) != checksum
            or revision() != version):
        raise RuntimeError('Python changed during snapshot')
    return dict(path=str(binary), package=version, sha256=checksum,
                stdlib_sha256=library_digest(library))


def inspect(prefix):
    import _sqlite3
    import _ssl

    binary = prefix / 'bin/python3'
    library = prefix / 'lib' / MINOR
    if (sys.prefix != str(prefix) or sys.exec_prefix != str(prefix)
            or Path(sys.executable) != binary or binary.resolve(strict=True) != binary
            or not binary.samefile('/proc/self/exe') or binary.stat().st_nlink != 1
            or library.resolve(strict=True) != library
            or any(not Path(m.__file__).resolve(strict=True).is_relative_to(library)
                   for m in (os, encodings, _ssl, _sqlite3))):
        raise RuntimeError('worker did not load the private Python runtime')
    return dict(path=str(binary), sha256=digest(binary), stdlib_sha256=library_digest(library))


if __name__ == '__main__':
    action, folder = sys.argv[1:]
    if not re.fullmatch('/(opt|tmp)/delugi-python-[0-9a-f]{32}', folder):
        raise ValueError('invalid testbed Python directory')
    print(json.dumps({'create': create, 'inspect': inspect}[action](Path(folder))))

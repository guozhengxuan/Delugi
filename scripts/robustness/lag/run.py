#!/usr/bin/env python3
"""Build Appendix D in a private workspace, leaving production and its wire format untouched."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
N = 31
F = (N-1)//3


def admissible(n, lag):
    """Appendix D, for the one-rotation range used in the experiment."""
    f = (n-1)//3
    return 3*f+1 == n and 3 <= lag <= n and all(
        (m*lag+e) % n for m in range(1, f+1) for e in range(f-m+1))


def stage(directory):
    """Link dependencies read-only by convention. Only the copied ordering crate is patched."""
    for name in ('Cargo.toml', 'Cargo.lock'):
        shutil.copy2(ROOT/name, directory/name)
    for name in ('shared', 'src', 'node'):
        (directory/name).symlink_to(ROOT/name, target_is_directory=True)
    (directory/'core').mkdir()
    for path in (ROOT/'core').iterdir():
        if path.name != 'delugi' and path.is_dir():
            (directory/'core'/path.name).symlink_to(path, target_is_directory=True)
    core = directory/'core/delugi'
    core.mkdir()
    shutil.copy2(ROOT/'core/delugi/Cargo.toml', core/'Cargo.toml')
    shutil.copytree(ROOT/'core/delugi/src', core/'src')
    (core/'examples').mkdir()
    shutil.copy2(HERE/'replay.rs', core/'examples/lag_replay.rs')
    return core


def build(directory, target):
    subprocess.run(['cargo', 'build', '--release', '--offline', '--locked', '-j', '3',
                    '-p', 'delugi-core', '--example', 'lag_replay', '--target-dir', str(target)],
                   check=True, cwd=directory)
    return target/'release/examples/lag_replay'


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def combine(files, dest):
    header = None
    with dest.open('x', newline='') as dst:
        output = csv.writer(dst, lineterminator='\n')
        for path in files:
            with path.open(newline='') as f:
                rows = csv.reader(f)
                first = next(rows)
                if header is None:
                    header = first
                    output.writerow(header)
                if header != first:
                    raise ValueError(f'header mismatch in {path}')
                output.writerows(rows)


def run(output, target):
    lags = [lag for lag in range(3, N+1) if admissible(N, lag)]
    assert lags == [3, 11, 16, 17, 21] and not admissible(4, 4)
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='lag-replay-') as work:
        work = Path(work)
        core = stage(work)
        manifest = {
            'evidence': 'signed Rust event replay, uniform virtual delays, zero local cost',
            'n': N, 'f': F, 'lags': lags, 'delta_ms': 10, 'bound_ms': 100,
            'revision': subprocess.check_output(['git','rev-parse','HEAD'], cwd=ROOT, text=True).strip(),
            'sources': {str(p.relative_to(core)): digest(p) for p in (core/'src').rglob('*.rs')},
            'runner': {p.name: digest(p) for p in [HERE/'run.py', HERE/'replay.rs', HERE/'lag.patch', ROOT/'Cargo.lock']},
            'executables': {}
        }
        original = build(work, target)
        manifest['executables']['stock'] = digest(original)
        subprocess.run([original, output/'stock'], check=True)
        subprocess.run(['git', 'apply', '--whitespace=error', str(HERE/'lag.patch')], cwd=core, check=True)
        for lag in lags:
            (core/'src/lag.rs').write_text(f'pub const LAG: u64 = {lag};\n')
            binary = build(work, target)
            manifest['executables'][str(lag)] = digest(binary)
            dest = output/f'lag-{lag}'
            subprocess.run([binary, dest], check=True)
            if lag == 3:
                for p in (output/'stock').iterdir():
                    if digest(p) != digest(dest/p.name):
                        raise ValueError(f'λ=3 differs from unpatched core in {p.name}')
                print('λ=3 replay artifacts match the unmodified engine byte-for-byte.', flush=True)
        for name in ('summary.csv','commits.csv','scan.csv'):
            combine([output/f'lag-{lag}'/name for lag in lags], output/name)
        manifest['outputs'] = {str(p.relative_to(output)): digest(p)
                               for p in output.rglob('*') if p.is_file()}
        (output/'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True)+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--target-dir', type=Path, default=Path(os.environ.get('CARGO_TARGET_DIR', ROOT/'target'/'lag-replay')))
    args = parser.parse_args()
    run(args.out.resolve(), args.target_dir.resolve())

"""Build and verify local opt-in counterpart bundles from identified source files."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
FORMAT = 'delugi-in-tree-counterpart-build-v1'


def digest(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def _sources(files):
    result = {}
    for name, path in sorted(files.items()):
        path = Path(path).resolve(strict=True)
        if not path.is_file() or Path(name).is_absolute() or '..' in Path(name).parts:
            raise ValueError(f'invalid source entry {name}')
        # A materialized native source can be outside the worktree. Its pinned
        # materializer + lock and patch are also inputs in the worktree.
        result[name] = {'path': str(path), 'sha256': digest(path)}
    return result


def _compiled_trees(trees):
    for root, expected in trees:
        actual = {p.relative_to(root).as_posix(): digest(p) for p in root.rglob('*') if p.is_file()}
        if actual != expected:
            raise ValueError(f'compiled input tree differs at {root}')


def build_bundle(profile, output, source_files, commands, products, env=None, *, compiled_trees=()):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    _compiled_trees(compiled_trees)
    before = _sources(source_files)
    results = []
    base_env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_INCREMENTAL='0')
    base_env.update(env or {})
    for idx, (cwd, argv, child_env) in enumerate(commands):
        active = dict(base_env, **(child_env or {}))
        argv = list(map(str, argv))
        with (output / f'build-{idx}.log').open('xb') as log:
            subprocess.run(argv, cwd=cwd, env=active, stdout=log, stderr=subprocess.STDOUT, check=True)
        rustc = ['rustc'] + ([argv[1]] if len(argv) > 1 and argv[1].startswith('+') else [])
        version = subprocess.check_output(rustc + ['-Vv'], cwd=cwd, env=active, text=True)
        results.append({'argv': argv, 'cwd': str(cwd), 'rustc': version,
                        'environment': {k: active[k] for k in sorted(active) if
                          k.startswith(('CARGO_PROFILE_', 'CARGO_TARGET_')) or k in
                          ('CARGO_HOME', 'CARGO_NET_OFFLINE', 'CARGO_INCREMENTAL', 'LIBCLANG_PATH', 'RUSTFLAGS')}})
    _compiled_trees(compiled_trees)
    if _sources(source_files) != before:
        raise ValueError('counterpart build inputs changed during compilation')
    artifacts = {}
    for key, (built, name) in products.items():
        if name != Path(name).name:
            raise ValueError('expected sibling executable name')
        dst = output / name
        shutil.copy2(built, dst)
        artifacts[key] = {'file': name, 'sha256': digest(dst), 'bytes': dst.stat().st_size}
    record = {'format': FORMAT, 'profile': profile, 'commands': results, 'sources': before,
              'compiled_trees': [{'path':str(p),'files':v} for p,v in compiled_trees],
              'artifacts': artifacts, 'status': 'built'}
    with (output / 'build-receipt.json').open('x') as stream:
        json.dump(record, stream, indent=2)
        stream.write('\n')
    return record


def verify_receipt(path, profile):
    path = Path(path).resolve(strict=True)
    rec = json.loads(path.read_bytes())
    if (rec.get('format'), rec.get('profile'), rec.get('status')) != (FORMAT, profile, 'built'):
        raise ValueError('in-tree counterpart receipt/profile mismatch')
    sources = rec['sources']
    if not sources or not rec['commands'] or not {'node', 'cli'} <= rec['artifacts'].keys():
        raise ValueError('incomplete counterpart build receipt')
    for name, file in sources.items():
        relative = Path(name)
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError(f'invalid repository source name: {name}')
        current = (ROOT / relative).resolve()
        if not current.is_relative_to(ROOT) or digest(current) != file['sha256']:
            raise ValueError(f'counterpart build source changed: {name}')
    result = {}
    for key, item in rec['artifacts'].items():
        name = item['file']
        binary = path.parent / name
        if (name != Path(name).name or binary.is_symlink() or not binary.is_file()
                or not os.access(binary, os.X_OK) or binary.stat().st_size != item['bytes']
                or digest(binary) != item['sha256']):
            raise ValueError(f'counterpart artifact mismatch for {key}')
        result[key] = binary
    if result['node'].name != profile + '-native':
        raise ValueError('wrong native executable for counterpart')
    return result, rec

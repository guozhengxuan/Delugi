"""Build and verify local opt-in counterpart bundles from identified source files."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
FORMAT = 'delugi-in-tree-counterpart-build-v1'
UNIFIED_FORMAT = 'delugi-unified-build-v1'
UNIFIED_BINARIES = {
    'delugi': {'cli': 'raptr-shared-node', 'node': 'raptr-shared-node'},
    'raptr': {'cli': 'raptr-shared-node', 'node': 'raptr-shared-node'},
    'simpleit-mempool': {'cli': 'simpleit-node', 'node': 'simpleit-mempool-native'},
    'simpleit-dispersed': {'cli': 'simpleit-node', 'node': 'simpleit-dispersed-native'},
    'autobahn': {'cli': 'autobahn-node', 'node': 'autobahn-native', 'verifier': 'autobahn-verifier'},
    'autobahn-blips': {'cli': 'autobahn-node', 'node': 'autobahn-blips-native', 'verifier': 'autobahn-blips-verifier'},
    'mysticeti-c': {'cli': 'mysticeti-node', 'node': 'mysticeti-c-native', 'replay': 'mysticeti-replay'},
    'commit-moonshot': {'cli': 'moonshot-node', 'node': 'moonshot-node', 'replay': 'moonshot-replay'},
}


def digest(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def cargo_package_inputs(package, binaries, *, embedded=(), env=None):
    """Resolve this host build and inventory local sources and the selected workspace lock."""
    package = Path(package).resolve(strict=True)
    env = dict(os.environ, **(env or {}))
    compiler = subprocess.check_output(['rustc', '+stable', '-vV'], cwd=package, env=env, text=True)
    host = next(line.split(': ', 1)[1] for line in compiler.splitlines() if line.startswith('host: '))
    metadata = json.loads(subprocess.check_output(
        ['cargo', '+stable', 'metadata', '--format-version', '1', '--offline', '--locked',
         '--filter-platform', host], cwd=package, env=env))
    packages = {p['id']: p for p in metadata['packages']}
    current = next(p for p in packages.values() if Path(p['manifest_path']) == package / 'Cargo.toml')
    if not set(binaries) <= {t['name'] for t in current['targets'] if 'bin' in t['kind']}:
        raise ValueError(f'missing requested Cargo binary in {package}')
    workspace = Path(metadata['workspace_root'])
    files = {workspace / 'Cargo.toml', workspace / 'Cargo.lock', *embedded}
    for parent in (package, *package.parents):
        if not parent.is_relative_to(ROOT):
            break
        files.update(p for p in (parent / '.cargo/config', parent / '.cargo/config.toml') if p.is_file())
    nodes = {n['id']: n for n in metadata['resolve']['nodes']}
    seen = set()
    pending = [current['id']]
    while pending:
        key = pending.pop()
        if key in seen:
            continue
        seen.add(key)
        pending.extend(dep['pkg'] for dep in nodes[key]['deps']
                       if any(kind['kind'] != 'dev' for kind in dep['dep_kinds']))
        p = packages[key]
        if p['source'] is not None:
            continue
        manifest = Path(p['manifest_path'])
        directory = manifest.parent
        files.add(manifest)
        files.update(Path(t['src_path']) for t in p['targets']
                     if t['name'] in binaries or set(t['kind']) & {'lib', 'proc-macro', 'custom-build'})
        for base, folders, names in os.walk(directory / 'src'):
            base = Path(base)
            folders[:] = [f for f in folders if f != '__pycache__' and not (base / f / 'Cargo.toml').is_file()]
            files.update(base / name for name in names if name.endswith('.rs'))
    paths = {p.resolve(strict=True) for p in files}
    if any(not p.is_file() or not p.is_relative_to(ROOT) for p in paths):
        raise ValueError('local Cargo source outside the repository')
    return {p.relative_to(ROOT).as_posix(): p for p in sorted(paths)}


def check_compiler_inputs(products, sources):
    """Cargo's final dep-info includes Rust module paths and compile-time include! inputs."""
    observed = {}
    for binary in products:
        binary = Path(binary).resolve(strict=True)
        depfile = binary.with_suffix('.d')
        # Cargo emits a Make rule with escaped spaces for each final binary.
        rule = depfile.read_text().replace('\\\n', ' ').strip()
        target, separator, dependencies = rule.partition(': ')
        targets = shlex.split(target)
        if not separator or len(targets) != 1 or Path(targets[0]).resolve(strict=True) != binary:
            raise ValueError(f'unexpected Cargo dependency record in {depfile}')
        paths = set()
        for entry in shlex.split(dependencies):
            path = Path(entry).resolve(strict=True)
            if path.is_relative_to(ROOT):
                name = path.relative_to(ROOT).as_posix()
                if name not in sources:
                    raise ValueError(f'compiled local input missing from build receipt: {path}')
                paths.add(name)
        observed[binary.name] = sorted(paths)
    return observed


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


def build_bundle(profile, output, source_files, commands, products, env=None, *, compiled_trees=(), cargo_binaries=(),
                 required_cargo_inputs=None):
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
    observed = check_compiler_inputs(cargo_binaries, source_files)
    for binary, required in (required_cargo_inputs or {}).items():
        if not set(required) <= set(observed.get(binary, ())):
            raise ValueError(f'{binary} did not compile its required implementation inputs')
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
    if observed:
        record['cargo_local_inputs'] = observed
    with (output / 'build-receipt.json').open('x') as stream:
        json.dump(record, stream, indent=2)
        stream.write('\n')
    return record


def verify_receipt(path, profile, *, source_root=None):
    path = Path(path).resolve(strict=True)
    root = ROOT if source_root is None else Path(source_root).resolve(strict=True)
    rec = json.loads(path.read_bytes())
    if rec.get('format') == UNIFIED_FORMAT:
        return verify_unified(path, rec, profile, root), rec
    if (rec.get('format'), rec.get('profile'), rec.get('status')) != (FORMAT, profile, 'built'):
        raise ValueError('in-tree counterpart receipt/profile mismatch')
    sources = rec['sources']
    if not sources or not rec['commands'] or not {'node', 'cli'} <= rec['artifacts'].keys():
        raise ValueError('incomplete counterpart build receipt')
    for name, file in sources.items():
        relative = Path(name)
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError(f'invalid repository source name: {name}')
        current = (root / relative).resolve()
        if not current.is_relative_to(root) or digest(current) != file['sha256']:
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


def verify_unified(path, record, profile, root, *, installed_common=False):
    """Check the selected native binaries against the current unified sources and lock."""
    roles = UNIFIED_BINARIES.get(profile)
    if installed_common and profile not in ('raptr', 'delugi'):
        raise ValueError('only the published common binary is installed as node')
    if not roles or record.get('status') != 'built':
        raise ValueError('incomplete unified build or unknown protocol')
    if digest(root / 'core/build/Cargo.lock') != record.get('lock_sha256'):
        raise ValueError('unified dependency lock changed')
    from build_unified_native import DEV_PACKAGE_PROFILES, RAPTR_ARCHIVE_SHA, RUST, inputs
    command = record.get('command', [])
    mode = record.get('profile')
    compiler = record.get('rustc', '').splitlines()
    if (f'release: {RUST}' not in compiler or record.get('upstream_raptr') != RAPTR_ARCHIVE_SHA
            or record.get('environment', {}).get('RUSTFLAGS') != '--cfg tokio_unstable'
            or record.get('dev_package_profiles') != DEV_PACKAGE_PROFILES):
        raise ValueError('unified compiler, native source or build settings differ')
    if (mode not in ('debug', 'release') or not isinstance(command, list) or '--locked' not in command
            or ('--release' in command) != (mode == 'release')):
        raise ValueError('unified Cargo command and build profile disagree')
    if inputs(root) != record.get('sources'):
        raise ValueError('unified source inventory differs from checkout')
    features = record.get('compiled_features', {})
    if profile in ('delugi', 'raptr'):
        requirements = {'delugi-core': 'rocksdb-records', 'raptr-qs': 'rocksdb-backend'}
    elif profile.startswith(('autobahn', 'simpleit-')):
        requirements = {roles['node']: 'benchmark'}
    elif profile == 'commit-moonshot':
        requirements = {'delugi-moonshot': 'simpleit-lanes'}
    else:
        requirements = {}
    if any(feature not in features.get(package, ()) for package, feature in requirements.items()):
        raise ValueError(f'unified build lacks required native features for {profile}')
    artifacts = record.get('artifacts', {})
    binaries = {}
    for name in set(roles.values()):
        item = artifacts.get(name, {})
        binary = path.parent / ('node' if installed_common else name)
        if (item.get('file') != name or binary.is_symlink() or not binary.is_file()
                or not os.access(binary, os.X_OK) or binary.stat().st_size != item.get('bytes')
                or digest(binary) != item.get('sha256')):
            raise ValueError(f'unified executable mismatch: {name}')
        binaries[name] = binary
    return {role: binaries[name] for role, name in roles.items()}

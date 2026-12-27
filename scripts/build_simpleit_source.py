#!/usr/bin/env python3
"""Build a profile-isolated Simple-IT node with decision evidence and its public CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

from counterpart_artifacts import ROOT, build_bundle, cargo_package_inputs, digest


def check_native_tree(root, expected):
    actual = {p.relative_to(root).as_posix(): digest(p) for p in root.rglob('*') if p.is_file()}
    if actual != expected:
        raise ValueError(f'native package differs from pinned inventory at {root}')


def build(profile, output, native_target, cli_target, *, cargo_home=None, materialized=None, release=False):
    package = ROOT / 'core/simple-it'
    evidence = package / 'evidence'
    if profile == 'simpleit-mempool':
        native = package / 'mempool'
        index_path = package / 'mempool-sources.json'
    elif profile == 'simpleit-dispersed' and materialized:
        native = Path(materialized).resolve() / 'workspace'
        index_path = package / 'dispersed/sources.json'
    else:
        raise ValueError('dispersed builds require a pinned source from dispersed/materialize.py')
    index = json.loads(index_path.read_bytes())
    check_native_tree(native,index['tree_files_sha256'])
    witness = json.loads((evidence/'sources.json').read_bytes())['profiles'][profile]
    # Identically named upstream packages can reuse the wrong executable if
    # built in a common Cargo target. Isolate by profile and exact source tree.
    identity = hashlib.sha256(json.dumps(witness['tree_files_sha256'],sort_keys=True).encode()).hexdigest()
    scoped = Path(native_target).resolve() / profile / identity
    scoped.mkdir(parents=True,exist_ok=True)
    prepared = scoped / 'source'
    if not prepared.exists():
        subprocess.run([sys.executable, '-B', evidence/'materialize.py', '--variant',profile,
                        '--source',native,'--output',prepared],check=True)
    workspace = prepared/'workspace'
    check_native_tree(workspace,witness['tree_files_sha256'])
    files = cargo_package_inputs(package, ["simpleit-node"], embedded=[evidence / "verify.py"])
    def include(path):
        files[path.relative_to(ROOT).as_posix()] = path
    if profile == "simpleit-mempool":
        for filename in ("mempool_eligibility.rs", "mempool_ingress.rs", "mempool_repair_tests.rs"):
            include(evidence / "native" / filename)
    for path in (index_path, Path(__file__).resolve(), ROOT/'scripts/counterpart_artifacts.py',
                 evidence/'materialize.py',
                 evidence/'sources.json', evidence/witness['patch'], evidence/'native/decision_journal.rs',
                 evidence/'verify.py'):
        include(path)
    for rel in index['tree_files_sha256']:
        if native.is_relative_to(ROOT):
            include(native / rel)
    for key in ('evaluation_patch','dependency_lock'):
        path = ROOT / index[key]
        if digest(path) != index[key+'_sha256']:
            raise ValueError('evaluation patch or lock differs from pinned manifest')
        include(path)
    if profile == 'simpleit-dispersed':
        include(package/'dispersed/materialize.py')
    cargo_home = str(Path(cargo_home or ROOT/'benchmark/.cache/autobahn-cargo').resolve())
    target = scoped/'target'
    mode = 'release' if release else 'debug'
    flags = ['--offline','--locked','--jobs','2'] + (['--release'] if release else [])
    native_env = {'CARGO_TARGET_DIR':str(target),'CARGO_HOME':cargo_home,
                  'CARGO_PROFILE_DEV_DEBUG':'0','CARGO_PROFILE_RELEASE_DEBUG':'0'}
    if platform.system() == 'Darwin':
        native_env['LIBCLANG_PATH'] = os.environ.get('LIBCLANG_PATH','/opt/homebrew/opt/llvm@14/lib')
    commands = [(workspace, ['cargo','+nightly','build','-p','node','--features','benchmark','--bin','node',*flags],native_env),
                (package, ['cargo','+stable','build','-p','simpleit-runtime','--bin','simpleit-node',*flags],{'CARGO_TARGET_DIR':str(cli_target)})]
    return build_bundle(profile,output,files,commands,{
        'node': (target/mode/'node', profile+'-native'),
        'cli': (cli_target/mode/'simpleit-node','simpleit-node')},
        compiled_trees=[(workspace,witness['tree_files_sha256'])],
        cargo_binaries=[cli_target/mode/'simpleit-node'])


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--profile',choices=['simpleit-mempool','simpleit-dispersed'],required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--native-target',type=Path,required=True)
    p.add_argument('--cli-target',type=Path,required=True)
    p.add_argument('--cargo-home',type=Path)
    p.add_argument('--materialized',type=Path)
    p.add_argument('--release',action='store_true')
    a = p.parse_args()
    build(a.profile,a.output,a.native_target.resolve(),a.cli_target.resolve(),cargo_home=a.cargo_home,
          materialized=a.materialized, release=a.release)
    print(a.output/'build-receipt.json')

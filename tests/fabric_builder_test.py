"""Builder lifecycle and cache isolation. No network, credentials, or provider required."""
from __future__ import annotations

from contextlib import nullcontext
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'benchmark'))
from bench import build
from bench.config import read
import common_cloud_build as worker
import common_cloud_controller as controller


class BuilderTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for key in ('known_hosts', 'identity'):
            (self.root/key).write_text('fixture')
        self.host = dict(replica=0, ssh='builder@192.0.2.1', advertised='10.0.0.1:8000', control_port=8001,
                         known_hosts_file=str(self.root/'known_hosts'), identity_file=str(self.root/'identity'),
                         budget=dict(cpus=[0,1], memory_bytes=16*2**30, enforcement='dedicated_host'))
        self.inventory = {'schema':1, 'hosts':[self.host]}
        self.builder = self.root/'builder.json'
        self.builder.write_text(json.dumps(self.inventory))
        self.settings = self.root/'settings.json'
        config = read(ROOT/'benchmark/settings.example.json')
        config.update(state_directory='state', artifacts='artifacts.json')
        self.settings.write_text(json.dumps(config))
        self.commit = 'a'*40
        self.connection = Mock()
        self.connection.python.return_value = '/usr/bin/python3'
        self.connection.command.return_value.stdout = '{"launcher":"fixture"}'
        self.factory = Mock(return_value=self.connection)
        self.sessions = self.enterContext(patch.object(build.aliyun_bench, 'campaign_connections',
                                                        return_value=nullcontext(self.factory)))
        self.manager = self.enterContext(patch.object(build,'InstanceManager',side_effect=AssertionError('provider')))
        self.git = self.enterContext(patch.object(build.subprocess, 'check_output', return_value=''))

    def dispatch(self, **kwargs):
        return build.execute(self.settings, 'dispatch', revision=self.commit, **kwargs)

    def test_dedicated_plan_pins_one_host_and_retries_without_touching_fleets(self):
        sent = self.dispatch(builder_inventory=self.builder)
        plan = read(sent['plan'])
        self.assertEqual(plan['host'],self.host)
        self.assertTrue(plan['dedicated_builder'])
        self.assertFalse(plan['install_packages'])
        self.assertEqual(sent, self.dispatch(builder_inventory=self.builder))
        argv = self.connection.command.call_args.args[0]
        self.assertIn('--dedicated-builder', argv[2])
        self.assertFalse((self.root/'state/testbeds').exists())
        self.manager.assert_not_called()
        other = self.dispatch(builder_inventory=self.builder, install_packages=True)
        self.assertNotEqual(sent['plan'],other['plan'])
        self.assertTrue(read(other['plan'])['install_packages'])
        (self.root/'known_hosts').write_text('new pin')
        self.assertNotEqual(sent['plan'],self.dispatch(builder_inventory=self.builder)['plan'])

    def test_refuse_ambiguous_or_invalid_selection_before_ssh_or_creation(self):
        for args in ({}, {'nodes':'4','builder_inventory':self.builder}, {'nodes':'invalid'}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.dispatch(**args)
        peer = dict(self.host, replica=1, ssh='builder@192.0.2.2', advertised='10.0.0.2:8000')
        self.builder.write_text(json.dumps(dict(self.inventory,hosts=[self.host,peer])))
        with self.assertRaisesRegex(ValueError, 'one host'):
            self.dispatch(builder_inventory=self.builder)
        self.git.return_value='?? unknown'
        with self.assertRaisesRegex(ValueError,'commit and push'):
            self.dispatch(nodes=4)
        self.manager.assert_not_called()
        self.sessions.assert_not_called()

    def test_explicit_fleet_still_builds_on_replica_zero(self):
        self.manager.side_effect = None
        manager = self.manager.return_value
        manager.create.return_value = self.inventory
        manager.root = self.root/'fleet'
        plan = read(self.dispatch(nodes='4')['plan'])
        manager.create.assert_called_once_with()
        self.assertTrue(plan['install_packages'])
        self.assertNotIn('dedicated_builder',plan)

    def test_fresh_nonce_only_after_collecting_a_confirmed_failed_attempt(self):
        sent = self.dispatch(builder_inventory=self.builder)
        plan = read(sent['plan'])
        collection = Path(sent['plan']).parent/'collected'
        (collection/'files').mkdir(parents=True)
        state = dict(plan,status='failed',cleanup_confirmed=False)
        (collection/'collection.json').write_text(json.dumps({'status':'failed','plan_sha256':plan['plan_sha256']}))
        status = collection/'files'/'status.json'
        status.write_text(json.dumps(state))
        with self.assertRaisesRegex(ValueError,'selected plan'):
            self.dispatch(builder_inventory=self.builder)
        state['cleanup_confirmed'] = True
        status.write_text(json.dumps(state))
        retry = self.dispatch(builder_inventory=self.builder)
        self.assertNotEqual(read(retry['plan'])['nonce'],plan['nonce'])
        self.assertEqual(read(status),state)
        self.assertEqual(self.dispatch(builder_inventory=self.builder),retry)

    def test_download_interruption_can_retry_and_rebind_offline(self):
        plan = read(self.dispatch(builder_inventory=self.builder)['plan'])
        state = {k:plan[k] for k in ('nonce','revision','worker_sha256','runtime_sha256',
                                    'dedicated_builder','install_packages')}
        state.update(status='completed',cleanup_confirmed=True)
        import campaign_execute
        payload = b'fixture'
        sha = hashlib.sha256(payload).hexdigest()
        index = {'common':{'sha256':sha},'native':{k:sha for k in campaign_execute.NATIVE_ROLES}}
        state['publication'] = index
        def serve(argv, **kwargs):
            contents = {'status.json':json.dumps(state).encode(),'publication/index.json':json.dumps(index).encode(),
                        'publication/common-node.tar.gz':payload}
            for profile in index['native']:
                contents['publication/'+profile+'.tar'] = payload
            with tarfile.open(fileobj=kwargs['stdout'],mode='w|') as out:
                for name,data in contents.items():
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    out.addfile(member,io.BytesIO(data))

        with patch.object(controller,'status',return_value={'status':state}):
            self.connection.command.side_effect = TimeoutError()
            with self.assertRaises(TimeoutError):
                build.execute(self.settings,'collect')
            self.connection.command.side_effect = serve
            with self.assertRaisesRegex(ValueError, 'verifier-receipt'):
                build.execute(self.settings,'collect')
        self.sessions.side_effect = AssertionError('re-binding opened SSH')
        self.assertEqual(self.dispatch(builder_inventory=self.builder)['status'],'completed')
        self.assertEqual(build.execute(self.settings,'status')['status']['status'],'completed')
        def bind(source, receipt, output):
            self.assertEqual(receipt, 'controller-receipt')
            self.assertTrue((source/'index.json').is_file())
            output.write_text('{"common":{"publication":"fixture"}}')
        with patch('sweep_artifacts.bind',side_effect=bind) as check:
            result=build.execute(self.settings,'collect',verifier_receipt='controller-receipt')
            check.assert_called_once()
        self.assertEqual(read(result['artifacts'])['common']['publication'],'fixture')
        self.assertTrue(Path(read(result['publication'])['archive']).is_file())
        (Path(result['directory'])/'collection.json').write_text('{"plan_sha256":"changed"}')
        with self.assertRaisesRegex(ValueError,'selected plan'):
            build.execute(self.settings,'collect')

    def test_export_and_collect_pin_compressed_and_legacy_releases(self):
        import campaign_execute
        self.assertEqual(set(worker.NATIVE_PROFILES), set(campaign_execute.NATIVE_ROLES))
        plan = controller.make_plan(self.inventory, self.commit, dedicated=True)
        for suffix in ('.tar.gz', '.tar'):
            root = self.root/('release'+suffix)
            publication = root/'publication'
            publication.mkdir(parents=True)
            with self.subTest(suffix=suffix), patch.object(worker, 'root_for', return_value=root):
                common = publication/'common-node.tar.gz'
                common.write_bytes(gzip.compress(b'common'))
                index = {'native': {}, 'common': {'sha256': worker.digest(common)}}
                if suffix == '.tar.gz':
                    index['native_suffix'] = suffix
                for profile in worker.NATIVE_PROFILES:
                    path = publication/(profile+suffix)
                    payload = profile.encode()
                    path.write_bytes(gzip.compress(payload) if suffix == '.tar.gz' else payload)
                    index['native'][profile] = worker.digest(path)
                worker.save(publication/'index.json', index)
                worker.save(root/'status.json', dict(plan, status='completed', cleanup_confirmed=True,
                                                     publication=index))
                stream = io.BytesIO()
                with patch.object(worker.sys, 'stdout', Mock(buffer=stream)):
                    worker.export(plan['nonce'])
                evidence = stream.getvalue()
                self.connection.command.side_effect = lambda argv, **kw: kw['stdout'].write(evidence)
                dest = self.root/('collected'+suffix)
                controller.collect(plan, self.connection, dest)
                for profile, sha in index['native'].items():
                    self.assertEqual(worker.digest(dest/'files/publication'/(profile+suffix)), sha)

                archive = publication/('mysticeti-c'+suffix)
                with tarfile.open(fileobj=io.BytesIO(evidence)) as collection:
                    pos = collection.getmember('publication/'+archive.name).offset_data + 2
                evidence = evidence[:pos] + bytes([evidence[pos]^1]) + evidence[pos+1:]
                bad = self.root/('bad'+suffix)
                with self.assertRaisesRegex(ValueError, 'native publication changed'):
                    controller.collect(plan, self.connection, bad)
                self.assertFalse(bad.exists())
                with archive.open('ab') as f:
                    f.write(b'changed')
                with self.assertRaisesRegex(ValueError, 'changed before export'):
                    worker.export(plan['nonce'])

    def test_archive_resolution_rejects_wrong_encoding_symlinks_and_paths(self):
        index = {'native': dict.fromkeys(worker.NATIVE_PROFILES), 'native_suffix': '../../outside'}
        with self.assertRaisesRegex(ValueError, 'unsupported'):
            worker.native_archives(self.root, index)
        index['native_suffix'] = '.tar.gz'
        first = self.root/(worker.NATIVE_PROFILES[0]+'.tar.gz')
        first.write_bytes(b'raw')
        with self.assertRaisesRegex(ValueError, 'encoding'):
            worker.native_archives(self.root, index)
        first.unlink()
        first.symlink_to(self.root/'identity')
        with self.assertRaisesRegex(ValueError, 'missing or ambiguous'):
            worker.native_archives(self.root, index)


class CompilerCacheTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home=Path(tmp.name).resolve()
        self.enterContext(patch.object(Path,'home',return_value=self.home))
        self.state={'compiler_archive':{'sha256':'a'*64}}
        self.root=self.home/'nonce'
        self.root.mkdir()
        for item in ('core/build/Cargo.lock','scripts/build_unified_native.py'):
            path=self.root/'source'/item
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text('pinned')
        self.env={'PATH':os.environ['PATH'], 'HOME':str(self.home)}

    def test_no_tool_keeps_clean_builder(self):
        with worker.cxx_environment(self.root, {'PATH':''}, self.state) as env:
            self.assertNotIn('CXX',env)
            self.assertFalse(self.state['cxx_cache']['enabled'])

    def test_private_locked_cache_with_stable_paths_and_changed_inputs(self):
        with patch.object(shutil,'which',return_value=__file__):
            with worker.cxx_environment(self.root,self.env,self.state) as env:
                self.assertEqual(env['CXX'],'ccache c++')
                self.assertEqual(env['CCACHE_BASEDIR'],str(self.root))
                cache=Path(env['CCACHE_DIR'])
                self.assertEqual(cache.stat().st_mode&0o777,0o700)
                key=read(env['CCACHE_EXTRAFILES'])
                with self.assertRaisesRegex(ValueError,'another build'):
                    with worker.cxx_environment(self.root,self.env,self.state):
                        self.fail('concurrent cache writer')
            (self.root/'source/core/build/Cargo.lock').write_text('changed')
            with worker.cxx_environment(self.root,self.env,self.state) as env:
                self.assertNotEqual(key,read(env['CCACHE_EXTRAFILES']))
            cache.chmod(0o755)
            with self.assertRaisesRegex(ValueError,'owner-only'):
                with worker.cxx_environment(self.root,self.env,self.state):
                    self.fail('unsafe shared cache')

    @unittest.skipUnless(shutil.which('ccache') and shutil.which('c++'), 'requires ccache and C++')
    def test_native_cache_invalidates_changed_input_and_flags(self):
        def compile_object(code, value):
            (self.root/'fixture.h').write_text(code)
            (self.root/'fixture.cc').write_text('#include "fixture.h"\nint value() { return N * K; }\n')
            with worker.cxx_environment(self.root,self.env,self.state) as env:
                output=self.root/'fixture.o'
                subprocess.run([*shlex.split(env['CXX']),f'-DK={value}','-c','fixture.cc','-o',str(output)],
                               check=True, cwd=self.root, env=env)
                return worker.digest(output)
        first=compile_object('#define N 10',2)
        self.assertEqual(first,compile_object('#define N 10',2))
        self.assertNotEqual(first,compile_object('#define N 11',2))
        self.assertNotEqual(first,compile_object('#define N 10',3))

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import run_simpleit_local as runner
import campaign_execute as campaign


class ConfigurationTests(unittest.TestCase):
    def test_mempool_has_no_autobahn_fast_consensus(self):
        args = ('simpleit-mempool', 4, 512, 65536, 100)
        default = runner.parameters(*args)
        self.assertIs(default['use_fast_path'], False)
        self.assertIs(default['use_optimistic_tips'], False)
        self.assertEqual(runner.parameters(*args, use_fast_path=False), default)
        for invalid in (True, 0, 'false', 1):
            with self.assertRaisesRegex(ValueError, 'use_fast_path'):
                runner.prepare(None, 'simpleit-mempool', '.', use_fast_path=invalid)
        for flag in (True, False):
            with self.assertRaisesRegex(ValueError, 'Dispersed'):
                runner.prepare(None, 'simpleit-dispersed', '.', use_fast_path=flag)

    def test_no_fast_path_assertion_is_mempool_only(self):
        args = ['runner', '--variant', 'simpleit-mempool', '--no-fast-path',
                '--source-build-receipt', '/fixture/receipt', '--output', '/fixture/out']
        with patch.object(sys, 'argv', args), patch.object(runner, 'execute', return_value={'status':'completed'}) as run, \
                patch('builtins.print'), patch.object(sys, 'stderr'):
            self.assertEqual(runner.main(), 0)
            self.assertIs(run.call_args.kwargs['use_fast_path'], False)
            args[2] = 'simpleit-dispersed'
            with self.assertRaises(SystemExit):
                runner.main()
            run.assert_called_once()

    def test_opt_rbc_scales_only_the_round_timer(self):
        for variant, field in (('simpleit-mempool', 'timeout_delay'),
                               ('simpleit-dispersed', 'max_header_delay')):
            for delta in (100, 1000):
                legacy = runner.parameters(variant, 4, 1, 65536, delta)
                self.assertEqual(legacy[field], delta)
                aligned = runner.parameters(variant, 4, 1, 65536, delta, round_timeout_multiplier=8)
                self.assertEqual(aligned, {**legacy, field: 8 * delta})
            for invalid in (0, True, 1.5, 2**64):
                with self.assertRaises(ValueError):
                    runner.parameters(variant, 4, 1, 65536, 100, round_timeout_multiplier=invalid)

    def test_campaign_round_timer_reaches_local_cli_and_remote_settings(self):
        config = json.loads((ROOT/'benchmark/configs/compact-campaign.native-services.json').read_text())
        for variant, field in (('simpleit-mempool', 'timeout_delay'),
                               ('simpleit-dispersed', 'max_header_delay')):
            for case, multiplier in (('healthy', 1), ('silent-first-leader', 8), ('missing-data', 3)):
                with self.subTest(variant=variant, case=case):
                    config['protocol_options'][variant] = {} if multiplier == 1 else {'round_timeout_multiplier':multiplier}
                    cell = campaign.adapters.resolve(config, variant, 4, 100, case)
                    timing = cell['effective']['timing']
                    native = cell['effective']['native_parameters']
                    self.assertEqual(timing['paper_round_timeout_multiplier'], 8)
                    self.assertEqual(timing['round_timeout_multiplier'], multiplier)
                    self.assertEqual(timing['round_timeout_field'], field)
                    self.assertEqual(timing['round_timeout_ms'], native[field])
                    self.assertEqual(native[field], 100 * multiplier)
                    self.assertEqual(native['sync_retry_delay'], 100)
                    if variant == 'simpleit-mempool':
                        self.assertEqual(native['max_header_delay'], 100)
                    command = campaign.adapters.local_command(cell, {'source_build_receipt':'/fixture/receipt'}, '/fixture/out')
                    with patch.object(sys, 'argv', command[1:]), patch.object(runner, 'execute', return_value={'status':'completed'}) as run, patch('builtins.print'):
                        self.assertEqual(runner.main(), 0)
                    self.assertEqual(run.call_args.kwargs['delta_ms'], 100)
                    self.assertEqual(run.call_args.kwargs['round_timeout_multiplier'], multiplier)
                    settings = campaign.native_settings(cell)
                    self.assertEqual(settings['round_timeout_multiplier'], multiplier)
                    self.assertEqual(settings['bound_ms'], 100)

    def test_remote_fixture_matches_native_parameters(self):
        # Stub key generation only. Exercise the actual remote fixture writer.
        def keygen(argv, **kwargs):
            if argv[1] == 'generate_keys':
                path = Path(argv[argv.index('--filename')+1])
                member = int(path.stem.split('-')[1])
                path.write_text(json.dumps({'name':base64.b64encode(bytes([member])*32).decode()}))
            else:
                self.assertEqual(argv[1], 'generate_bls_keys')
                for member in range(4):
                    (Path(kwargs['cwd'])/f'bls-{member}.json').write_text(json.dumps({'nameg2':str(member)}))

        config = json.loads((ROOT/'benchmark/configs/compact-campaign.native-services.json').read_text())
        config['timing']['Delta_ms'] = 1000
        native = campaign.remote_native.native
        for variant in ('simpleit-mempool', 'simpleit-dispersed'):
            config['protocol_options'][variant] = {'round_timeout_multiplier':8}
            cell = campaign.adapters.resolve(config, variant, 4, 100, 'silent-first-leader')
            values = campaign.native_settings(cell)
            values.pop('network')
            cfg = native.settings(values, 4, variant)
            with tempfile.TemporaryDirectory() as root, patch.object(runner.subprocess, 'run', side_effect=keygen), \
                    patch.object(runner.simpleit_auth, 'certificates', return_value={'ca_sha256':'fixture','configs':{}}):
                native.generate(variant, root, ['127.0.0.1']*4, {'node':'fixture'}, cfg, '1'*32)
                fixture = Path(root)/'fixture'
                self.assertEqual(json.loads((fixture/'parameters.json').read_text()), cell['effective']['native_parameters'])
                run = json.loads((fixture/'remote-run.json').read_text())
                self.assertEqual(run['ordering_rbc'], 'opt-rbc')
                if variant == 'simpleit-mempool':
                    self.assertIs(run['use_fast_path'], False)
                else:
                    self.assertNotIn('use_fast_path', run)
                mapping = run['timer_mapping']
                self.assertEqual(mapping['round_timeout_multiplier'], 8)
                self.assertEqual(mapping['native_round_timeout_ms'], 8000)
                self.assertEqual(mapping['round_timeout_field'], cell['effective']['timing']['round_timeout_field'])

    def test_round_multiplier_validation_precedes_launch(self):
        config = json.loads((ROOT/'benchmark/configs/compact-campaign.native-services.json').read_text())
        placement = campaign.remote_native.native.settings
        for variant in ('simpleit-mempool', 'simpleit-dispersed'):
            self.assertEqual(placement({'warmup':0}, 4, variant)['round_timeout_multiplier'], 1)
            for invalid in (None, 0, -1, True, 1.5, '8', (2**64-1)//100+1):
                config['protocol_options'][variant] = {'round_timeout_multiplier':invalid}
                with self.assertRaisesRegex(ValueError, 'round timeout multiplier'):
                    campaign.adapters.resolve(config, variant, 4, 100)
                with self.assertRaisesRegex(ValueError, 'round timeout multiplier'):
                    placement({'warmup':0, 'round_timeout_multiplier':invalid}, 4, variant)
        with self.assertRaisesRegex(ValueError, 'unsupported'):
            placement({'round_timeout_multiplier':8}, 4, 'autobahn')

    def test_exact_committee_and_payload_budget_mapping(self):
        for variant in ('simpleit-mempool','simpleit-dispersed'):
            for n,f,q in ((4,1,3),(5,1,4),(6,1,5),(7,2,5),(10,3,7),(20,6,14),(49,16,33),(50,16,34)):
                cfg=runner.parameters(variant,n,512,65536,100)
                self.assertEqual(cfg['f_num'],f)
                self.assertEqual(n-cfg['f_num'],q)
                self.assertEqual(cfg['header_size'],128*(512+52))
                self.assertEqual(cfg['max_header_delay'],100)
        with self.assertRaises(ValueError):runner.parameters('simpleit',50,512,65536,100)
        for n in (3,51,4.0,True):
            with self.assertRaises(ValueError):runner.parameters('simpleit-mempool',n,512,65536,100)
        with self.assertRaises(ValueError):runner.parameters('simpleit-mempool',50,512,511,100)


@unittest.skipUnless(os.environ.get('SIMPLEIT_ARCHIVE') and os.environ.get('SIMPLEIT_BINARY'),
                     'requires a real signed native Simple-IT archive')
class NativeArchiveTests(unittest.TestCase):
    def setUp(self):
        self.archive=Path(os.environ['SIMPLEIT_ARCHIVE']).resolve()
        self.binary=Path(os.environ['SIMPLEIT_BINARY']).resolve()
        self.config=self.archive/'workload-0.json'
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/'observer';self.root.mkdir()
        for name in ('requests.jsonl','output.jsonl','final.json'):
            shutil.copyfile(self.archive/'observer-0'/name,self.root/name)
        # The unified build includes the decision journal in the signed receipt.
        journal=self.archive/'observer-0'/'decisions.jsonl'
        if journal.is_file():
            shutil.copyfile(journal,self.root/journal.name)
        public = self.archive/'threshold-public.json'
        if public.is_file():
            shutil.copyfile(public, self.root.parent/public.name)

    def verify(self):
        return subprocess.run([str(self.binary),'verify_evaluation','--configuration',str(self.config),
            '--directory',str(self.root)],capture_output=True,timeout=60).returncode==0

    def resign(self,change=None):
        receipt=json.loads((self.root/'final.json').read_text());body=receipt['body']
        for entry in body['files']:
            path=self.root/entry['name'];entry.update(bytes=path.stat().st_size,sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        if change:change(body)
        raw=json.dumps(body,sort_keys=True,separators=(',',':')).encode()
        secret=json.loads(Path(json.loads(self.config.read_text())['native_key']).read_text())['secret']
        seed=base64.b64decode(secret,validate=True)[:32]
        key=Path(self.tmp.name)/'test-key.der';key.write_bytes(bytes.fromhex('302e020100300506032b657004220420')+seed);key.chmod(0o600)
        message=Path(self.tmp.name)/'digest';message.write_bytes(hashlib.sha256(raw).digest())
        signature=subprocess.check_output(['openssl','pkeyutl','-sign','-rawin','-keyform','DER','-inkey',str(key),'-in',str(message)],stderr=subprocess.DEVNULL)
        receipt.update(body=body,body_hex=raw.hex(),signature={'part1':list(signature[:32]),'part2':list(signature[32:])})
        (self.root/'final.json').write_text(json.dumps(receipt))

    def test_valid_and_truncated_signed_evidence(self):
        self.assertTrue(self.verify())
        path=self.root/'output.jsonl';path.write_bytes(path.read_bytes()[:-1]);self.resign()
        self.assertFalse(self.verify())

    def test_mempool_preconnect_preserves_the_signed_input_epoch(self):
        body = json.loads((self.root/'final.json').read_text())['body']
        startup = body.get('traffic', {}).get('startup')
        if startup is None:
            self.skipTest('requires a unified Mempool startup record')
        self.assertTrue(self.verify())
        epoch = body['epoch_us']
        with (self.root/'requests.jsonl').open() as requests:
            first = {'batch_ready_us': None, 'rejected_us': None}
            for line in requests:
                row = json.loads(line)
                for key in ('scheduled_us', 'offered_us', 'admitted_us', 'batch_ready_us', 'materialized_us'):
                    if row[key] is not None:
                        self.assertGreaterEqual(row[key], epoch)
                for key in first:
                    if first[key] is None:
                        first[key] = row[key]
        self.assertEqual(first['batch_ready_us'], startup['first_batch_us'])
        self.assertEqual(first['rejected_us'], startup['first_rejection_us'])
        # Even a re-signed receipt must respect the committee and epoch.
        self.resign(lambda b: b['traffic']['startup'].update(observer_initialized_us=epoch - 1))
        self.assertFalse(self.verify())
        self.resign(lambda b: b['traffic']['startup'].update(
            observer_initialized_us=startup['observer_initialized_us'],
            first_tls_completed_before_epoch=startup['primary_peers'] + 1))
        self.assertFalse(self.verify())

    def test_committed_threshold_key_set_is_required_for_replay(self):
        if not json.loads(self.config.read_bytes()).get('threshold_public_sha256'):
            self.skipTest('requires authenticated Mempool evidence')
        self.assertTrue(self.verify())
        public = self.root.parent/'threshold-public.json'
        public.write_bytes(public.read_bytes() + b'\n')
        self.assertFalse(self.verify())

    def test_threshold_decisions_are_verified_beyond_the_observer_signature(self):
        cfg = json.loads(self.config.read_bytes())
        if not cfg.get('threshold_public_sha256'):
            self.skipTest('requires authenticated Mempool evidence')
        lanes_only = cfg.get('threshold_lanes_only', False)
        path = self.root/'decisions.jsonl'
        original = path.read_bytes().splitlines()
        self.resign()
        self.assertTrue(self.verify(), "the re-signed unaltered journal must pass")
        for event, field in [('cut_certificate', 'certificate'), ('decide', 'message')]:
            lines = original.copy()
            index = next(i for i,line in enumerate(lines) if json.loads(line)['event']==event)
            row = json.loads(lines[index])
            if lanes_only:
                self.assertIsNone(row[field]['proof'])
                row[field]['proof'] = [2, [0]*96]
            else:
                tag, signature = row[field]['proof']
                self.assertEqual((tag,len(signature)), (2 if event=='cut_certificate' else 4, 96))
                row[field]['round'] += 1
            lines[index] = json.dumps(row,separators=(',',':')).encode()
            path.write_bytes(b'\n'.join(lines) + b'\n')
            self.resign(lambda body: body['decision_evidence']['file'].update(
                bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
            self.assertFalse(self.verify(), event)

    def test_native_content_corruption_survives_file_resigning_but_is_rejected(self):
        path=self.root/'output.jsonl';lines=path.read_text().splitlines();row=json.loads(lines[0])
        raw=bytearray.fromhex(row['native_header_bincode_hex']);raw[-1]^=1
        row['native_header_bincode_hex']=raw.hex();lines[0]=json.dumps(row)
        path.write_text('\n'.join(lines)+'\n');self.resign();self.assertFalse(self.verify())

    def test_impossible_endpoint_and_false_population_are_rejected(self):
        path=self.root/'requests.jsonl';lines=path.read_text().splitlines()
        for index,line in enumerate(lines):
            row=json.loads(line)
            if row['materialized_us'] is not None:
                row['materialized_us']=row['admitted_us']-1;lines[index]=json.dumps(row);break
        else:self.fail('live fixture must have completed requests')
        path.write_text('\n'.join(lines)+'\n');self.resign();self.assertFalse(self.verify())

    def test_signature_and_signed_count_mismatch(self):
        receipt=json.loads((self.root/'final.json').read_text());receipt['signature']['part1'][0]^=1
        (self.root/'final.json').write_text(json.dumps(receipt));self.assertFalse(self.verify())
        self.resign(lambda body:body['populations'].update(completed=body['populations']['completed']+1))
        self.assertFalse(self.verify())


if __name__=='__main__':unittest.main()

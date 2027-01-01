import copy
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import common_sustained_remote as remote
import campaign_adapters


class CommonLifecycle(unittest.TestCase):
    def test_delugi_local_and_remote_use_the_same_resolved_profile(self):
        config=json.loads((ROOT/'benchmark/configs/compact-campaign.native-services.json').read_text())
        resolved=campaign_adapters.resolve(config,'delugi',4,100,'silent-first-leader')
        verifier={'binary':'/fixture/node','build_receipt':'/fixture/receipt'}
        local=campaign_adapters.local_command(resolved,verifier,'/tmp/diagnostic')
        self.assertEqual(local[local.index('--ordering-mode')+1],'recovery')
        with tempfile.TemporaryDirectory() as tmp, \
             patch('run_network.verify_shared_delugi_build'), \
             patch('run_network.archive_shared_delugi_build',return_value={}), \
             patch('spec_provenance.archive_current_spec',return_value={}) as archive, \
             patch('spec_provenance.verify_spec_unchanged'), \
             patch.object(remote,'DelugiDeployment'), \
             patch.object(remote.delugi,'run_trial',return_value={}) as trial:
            remote.run_delugi(resolved,{'hosts':[]},verifier,Path(tmp)/'run')
        self.assertEqual(archive.call_args.kwargs['ordering_mode'],'recovery')
        self.assertEqual(archive.call_args.args[0].name,'spec-2026-12-17.json')
        self.assertEqual(trial.call_args.kwargs['ordering_mode'],'recovery')
        self.assertTrue(trial.call_args.kwargs['silent_first_leader'])

    def run_fixture(self,case='healthy',fail_verify=False,n=4,log_sample_hosts=None,
                    manifest=False, invalid_proof=False):
        c=json.loads((ROOT/'benchmark/configs/compact-campaign.native-services.json').read_text())
        c['committees']=[n]
        if manifest:
            c['protocol_options']['raptr']['transaction_authentication'] = 'consensus_only'
        signatures = [f'{i+1:0128x}' for i in range(n)]
        selected=campaign_adapters.resolve(c,'raptr',n,1001,case)
        prepared={};ready=set();events=[];verified={};parent=self
        hosts=[{'replica':i,'advertised':f'10.0.0.{i+1}:8000','artifact':{'directory':'/publication','binary_sha256':'a'*64},'budget':{}} for i in range(n)]
        class Connection:
            def __init__(self,h):self.i=h['replica']
            def preflight(self):return {'verified':True}
            def python(self):return '/usr/bin/python3'
            def command(self,*a,**k):return SimpleNamespace(returncode=0)
            def rpc(self,r):
                events.append((self.i,r['action']))
                if r['action']=='keygen':
                    parent.assertEqual(r['nodes'],n)
                    parent.assertIn(n,remote.worker.envelope(r)['nodes'])
                    return {'files_hex':{'committee.json':'7b7d','genesis-ledger.bcs':'00',**{f'key-{i}.json':'01' for i in range(n)}}}
                if r['action']=='stage-raptr-network':
                    parent.assertEqual(r['artifact'],'/publication')
                    return {'staged':True}
                if r['action']=='prepare':
                    parent.assertEqual(set(r['keys_hex']),{f'key-{self.i}.json','committee.json','genesis-ledger.bcs'})
                    prepared[self.i]=copy.deepcopy(r);return {'prepared':True}
                if r['action'] in ('raptr-authorization', 'install-raptr-authorizations'):
                    parent.assertTrue(manifest)
                    parent.assertEqual(r['configuration_sha256'], prepared[self.i]['configuration_sha256'])
                    if r['action']=='raptr-authorization':
                        return {'origin': self.i, 'configuration_sha256': r['configuration_sha256'],
                                'finite_request_authorization_hex': signatures[0 if invalid_proof else self.i]}
                    parent.assertEqual(r['signatures'], signatures)
                    return {'installed': n, 'configuration_sha256': r['configuration_sha256']}
                if r['action']=='ready':ready.add(self.i);return {'id':self.i,'configuration_sha256':prepared[self.i]['configuration_sha256']}
                if r['action']=='arm':
                    parent.assertEqual(ready,set(range(n)))
                    return {'epoch_us':(self.i+1)*10**12}
                if r['action']=='pause':return {'paused':True,'observed_state':'T'}
                if r['action']=='status':return {'resource-summary':{'status':'completed','cleanup_confirmed':True}}
                if r['action']=='verify':
                    if fail_verify and self.i==2:raise ValueError('invalid native certificate')
                    verified[self.i]={'verified':True};return verified[self.i]
                if r['action']=='abort':return {'cleanup_confirmed':True}
                return {'started':True}
            def collect(self,nonce,path,compact=False,omit_process_logs=False):
                parent.assertEqual(set(verified), set(range(n)) - ({1} if case=='silent-first-leader' else set()))
                events.append((self.i, 'omit' if omit_process_logs else 'full'))
                parent.assertTrue(compact);files=Path(path)/'files';files.mkdir(parents=True)
                (files/'config.json').write_text(prepared[self.i]['config_text'])
                (files/'verification.json').write_text(json.dumps(verified[self.i]))
                (files/'replicas'/f'node-{self.i}').mkdir(parents=True)
                return {'collected':True}
        class Network:
            def __init__(self,*a):self.network_evidence={'test':'no network operations'}
            def configure_network(self):
                parent.assertEqual(sorted(i for i,a in events if a=='stage-raptr-network'),list(range(n)))
                parent.assertFalse(prepared)
                return self.network_evidence
            def clear_network(self):self.network_evidence['cleared']=True
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'run'
            with patch.object(remote,'NativeNetwork',Network),patch.object(remote.raptr,'bound_files',return_value={}),patch.object(remote.raptr,'normalize',return_value={'verified_test_reduction':True}) as normal:
                result=remote.run_raptr(selected,{'hosts':hosts},out,Connection,log_sample_hosts=log_sample_hosts)
                if not fail_verify and not invalid_proof:
                    cfg=normal.call_args.args[0]
                    self.assertEqual(cfg.get('transaction_authentication'), 'consensus_only' if manifest else None)
                    parent.assertEqual(cfg['deployment_profile'],remote.worker.raptr_private_profile(n))
                    self.assertEqual(cfg,json.loads((out/'config.json').read_text()))
                    self.assertTrue(cfg['output_directory'].startswith('/tmp/delugi-cloud-'))
                    self.assertEqual(normal.call_args.kwargs['replica_directory'],out/'replicas')
                    self.assertFalse(list(out.rglob('key-*.json')))
            return result,events
    def test_collect_then_install_before_readiness_including_silent_origins(self):
        for n, case in [(31, 'healthy'), (4, 'silent-first-leader')]:
            result, events = self.run_fixture(case=case, n=n, manifest=True)
            self.assertEqual(result['status'], 'completed', result.get('error'))
            self.assertEqual(result['origin_authorizations']['origins'], n)
            steps = [a for _, a in events if a in ('raptr-authorization', 'install-raptr-authorizations', 'ready')]
            self.assertEqual(steps, ['raptr-authorization']*n + ['install-raptr-authorizations']*n + ['ready']*n)

    def test_duplicate_authorization_aborts_without_arming(self):
        result, events = self.run_fixture(manifest=True, invalid_proof=True)
        self.assertEqual(result['status'], 'failed')
        self.assertIn('duplicate Raptr origin authorization', result['error'])
        self.assertFalse(any(a in ('arm', 'ready', 'verify', 'install-raptr-authorizations') for _, a in events))
        self.assertEqual({i for i, a in events if a=='abort'}, set(range(4)))

    def test_sampling_only_after_every_verification_and_only_on_healthy_runs(self):
        for k in (0,1,4):
            result,events=self.run_fixture(log_sample_hosts=k)
            self.assertEqual(result['status'],'completed')
            self.assertEqual(set(result['collection']),set(range(4)))
            kept=[i for i,a in events if a=='full']
            self.assertEqual(len(kept),k)
            self.assertEqual(sorted(kept),result['log_sampling']['selected_replicas'])
        result,events=self.run_fixture('silent-first-leader',log_sample_hosts=0)
        self.assertNotIn('log_sampling',result)
        self.assertEqual({i for i,a in events if a=='full'},{0,2,3})
        result,events=self.run_fixture(fail_verify=True,log_sample_hosts=0)
        self.assertEqual(result['status'],'failed')
        self.assertFalse(any(a=='omit' for i,a in events))
    def test_private_profile_and_worker_size_envelope(self):
        self.assertEqual(remote.worker.envelope({})['nodes'],(4,))
        for n,profile in ((4,'n4'),(7,'3f1'),(10,'n10-n50'),(13,'3f1'),(31,'3f1'),(50,'n10-n50')):
            self.assertEqual(remote.worker.raptr_private_profile(n),f'private-ipv4-{profile}-v1')
        for n in (4.0,20,34,49):
            with self.assertRaises(ValueError):
                remote.worker.raptr_private_profile(n)
        result,_=self.run_fixture(n=13)
        self.assertEqual(result['status'],'completed')
        self.assertEqual(len(result['arm']),13)
    def test_prepare_all_before_host_local_arm_and_collect_without_rewriting_config(self):
        result,events=self.run_fixture();self.assertEqual(result['status'],'completed')
        self.assertEqual(len(result['arm']),4)
        self.assertEqual(set(result['arm_rpc_bounds']), set(result['arm']))
        for times in result['arm_rpc_bounds'].values():
            self.assertLessEqual(times['controller_send_monotonic_ns'], times['controller_receive_monotonic_ns'])
        self.assertEqual(len({r['epoch_us'] for r in result['arm'].values()}),4)
        self.assertTrue(result['network']['cleared'])
    def test_31_member_raptr_stages_before_calibration(self):
        result,_=self.run_fixture(n=31)
        self.assertEqual(result['status'],'completed')
        self.assertEqual(len(result['ready']),31)
    def test_native_verification_failure_still_aborts_every_owned_host(self):
        result,events=self.run_fixture(fail_verify=True)
        self.assertEqual(result['status'],'failed');self.assertIn('invalid native certificate',result['error'])
        self.assertEqual({i for i,a in events if a=='abort'},set(range(4)))
        self.assertNotIn('collection',result)
    def test_silent_native_leader_is_paused_before_arm_and_excluded_from_credit(self):
        result,events=self.run_fixture('silent-first-leader');self.assertEqual(result['status'],'completed')
        self.assertEqual(result['correct_replicas'],[0,2,3]);self.assertNotIn(1,result['arm'])
        first_arm=min(i for i,(_,action) in enumerate(events) if action=='arm')
        self.assertLess(events.index((1,'pause')),first_arm)
        self.assertEqual(events.count((1,'pause')),2)

if __name__=='__main__':unittest.main()

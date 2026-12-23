import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import remote_native as remote
import counterpart_artifacts
from baselines import simpleit, simpleit_remote


@unittest.skipUnless(os.environ.get('SIMPLEIT_REMOTE_RECEIPT') and os.environ.get('SIMPLEIT_REMOTE_VARIANT'),
    'requires a pinned native Simple-IT executable')
class NativeRemoteLifecycle(unittest.TestCase):
    def test_real_native_prepare_arm_freeze_verify_export_and_secret_sealing(self):
        self.exercise(False)

    def test_threshold_mempool_and_native_ordering(self):
        if (os.environ['SIMPLEIT_REMOTE_VARIANT']!='simpleit-mempool' or
                json.loads(Path(os.environ['SIMPLEIT_REMOTE_RECEIPT']).read_bytes()).get('format')!=counterpart_artifacts.UNIFIED_FORMAT):
            self.skipTest('requires a unified Mempool build')
        for nodes in (4, 6):
            with self.subTest(nodes=nodes):
                self.exercise(True, nodes)

    def exercise(self, threshold, nodes=4):
        variant=os.environ['SIMPLEIT_REMOTE_VARIANT']
        receipt=Path(os.environ['SIMPLEIT_REMOTE_RECEIPT'])
        if json.loads(receipt.read_bytes()).get('format')==counterpart_artifacts.UNIFIED_FORMAT:
            roles,record=counterpart_artifacts.verify_receipt(receipt,variant)
            binary=roles['node']
            build={'identity':{'format':record['format'],'profile':variant,
                               'receipt_sha256':counterpart_artifacts.digest(receipt)},
                   'binary':record['artifacts'][binary.name]}
        else:
            binary,build=simpleit.verify_build(receipt,variant)
        output=os.environ.get('SIMPLEIT_REMOTE_OUTPUT')
        if output:
            if threshold:output+='-lanes' if nodes==4 else f'-lanes-n{nodes}'
            base=Path(output).resolve();base.mkdir(parents=True,exist_ok=False)
        else:
            tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);base=Path(tmp.name).resolve()
        # These are the exact remote port assignments. Refuse an occupied port.
        sockets=[]
        try:
            for port in range(9000,9000+6*nodes):
                s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                s.bind(('127.0.0.1',port));sockets.append(s)
        finally:
            for s in sockets:s.close()
        cfg=remote.native.settings({'population_profile':'compact-n10-n50-v1','rate':1001,'duration':2,
            'drain':1,'warmup':0,'batch_bytes':65536,'useful_bytes':128,
            **({'threshold_signatures':True} if threshold else {})},nodes,variant)
        ceremony=base/'ceremony';ceremony.mkdir()
        nonce='a'*32
        binaries={'node':{'path':str(binary)}}
        if threshold:binaries['cli']={'path':str(roles['cli'])}
        generate={'protocol':variant,'nonce':nonce,'settings':cfg,'ips':['127.0.0.1']*nodes,
                  'host':{'replica':0,'native_binaries':binaries},'action':'generate'}
        with patch.object(remote,'checked_root',return_value=ceremony),patch.object(remote,'check_artifacts'):
            generated=remote.rpc(generate)
        roots=[];requests=[]
        for i in range(nodes):
            root=base/f'host-{i}';root.mkdir();roots.append(root)
            (root/'incoming').mkdir()
            shutil.copyfile(ceremony/f'configuration-{i}.tar',root/'configuration.tar')
            with patch.object(remote,'checked_root',return_value=root):
                remote.rpc({'action':'install','replica':i,'nonce':nonce,'sha256':generated[str(i)]['sha256']})
            # Real hosts share one absolute path. Relocate that path and its
            # workload digest only for the separate directories on loopback.
            for path in (root/'fixture').rglob('*.json'):
                path.write_bytes(path.read_bytes().replace(str(ceremony).encode(),str(root).encode()))
            if threshold:
                fixture=root/'fixture'
                config=fixture/'public-config.json'
                public=json.loads(config.read_bytes())
                public['replicas'][i]['workload_sha256']=remote.prep.sha(fixture/f'workload-{i}.json')
                config.write_text(json.dumps(public))
                share=remote.threshold.share(fixture/'private-keys/threshold',generated[str(i)]['authority'])
                self.assertEqual(list(share.parent.iterdir()),[share])
                self.assertEqual(share.stat().st_mode&0o077,0)
            self.assertEqual(len(list((root/'fixture/private-keys').glob('*.json'))),1)
            self.assertFalse((root/'fixture/private-tls/controller-ca.key').exists())
            requests.append({'protocol':variant,'nonce':nonce,'plan_sha256':'b'*64,'settings':cfg,
                'host':{'replica':i,'native_binaries':binaries}})
        archive=generated['0']
        with patch.object(remote,'checked_root',return_value=ceremony):
            sealed=remote.rpc(requests[0]|{'action':'seal_configuration','sha256':archive['sha256']})
            self.assertTrue(sealed['sealed'])
            self.assertEqual(remote.rpc(requests[0]|{'action':'seal_configuration','sha256':archive['sha256']}),sealed)
        self.assertEqual(len(list((ceremony/'fixture/private-keys').glob('*.json'))),1)
        if threshold:self.assertEqual(len(list((ceremony/'fixture/private-keys/threshold').glob('*.json'))),1)
        self.assertFalse((ceremony/'fixture/private-tls/controller-ca.key').exists())
        with concurrent.futures.ThreadPoolExecutor(max_workers=nodes) as pool:
            futures=[pool.submit(simpleit_remote.run_host,r,root,{'test':'native macOS lifecycle; Linux resource wrapper separately tested'}) for r,root in zip(requests,roots)]
            try:
                deadline=time.monotonic()+20
                while not all((root/'readiness.json').exists() for root in roots):
                    self.assertFalse(any(f.done() for f in futures),'worker exited before readiness')
                    self.assertLess(time.monotonic(),deadline);time.sleep(.02)
                if variant == 'simpleit-mempool':
                    for i, root in enumerate(roots):
                        observer = root / f'fixture/observer-{i}'
                        self.assertTrue((observer/'ready.json').is_file())
                        for name in ('decisions.jsonl', 'output.jsonl', 'requests.jsonl', 'final.json'):
                            self.assertFalse((observer/name).exists())
                for request,root in zip(requests,roots):
                    remote.publish_startup(root,'arm.json',remote.startup_identity(request)|{'state':'arm_requested',
                        'readiness_sha256':remote.prep.sha(root/'readiness.json')})
                self.assertEqual([f.result(timeout=300) for f in futures],[0]*nodes)
            finally:
                for request,root in zip(requests,roots):
                    if not (root/'abort.json').exists():remote.publish_startup(root,'abort.json',remote.startup_identity(request)|{'state':'abort_requested'})
        hosts={i:{'result':json.loads((root/'result.json').read_bytes())} for i,root in enumerate(roots)}
        exported=base/'exported';exported.mkdir()
        for i,root in enumerate(roots):
            names=list(remote.runtime_evidence.selected_files(root))+simpleit_remote.evidence_files(root,i)
            self.assertFalse(any('/private-' in name or 'configuration.tar' in name for name in names))
            metadata=remote.startup_identity(requests[i])
            destination=exported/f'host-{i}';destination.mkdir()
            with tempfile.TemporaryFile() as stream:
                remote.runtime_evidence.pack(root,names,stream,metadata)
                stream.seek(0)
                remote.runtime_evidence.unpack(stream,destination,expected_metadata=metadata)
        checked=simpleit_remote.verify_collected(exported,cfg,set(range(nodes)),ceremony=generated,hosts=hosts)
        if threshold:
            phases=checked['threshold_metrics']['phases']
            for phase in ('availability','prepare'):
                self.assertTrue(all(phases[phase].values()))
            self.assertFalse(any(phases['confirm'].values()))
            if nodes==6:
                # Three votes certify a remote lane even though two support a cut.
                self.assertTrue(all(phases['fast'].values()))
        self.assertTrue(checked['exact_native_prefix_agreement'])
        archives=[]
        for i in range(nodes):
            root=exported/f'host-{i}'
            names=simpleit_remote.evidence_files(root,i)
            self.assertTrue(any(name.endswith('final.json') for name in names))
            self.assertFalse(any('/private-' in name for name in names))
            if variant == 'simpleit-mempool':
                body = json.loads((root/f'fixture/observer-{i}/final.json').read_bytes())['body']
                if build['identity'].get('format') == counterpart_artifacts.UNIFIED_FORMAT:
                    startup = body['traffic']['startup']
                    self.assertEqual(startup, hosts[i]['result']['traffic']['startup'])
                    self.assertEqual(startup['queue_capacity'], 4096)
                    self.assertEqual(startup['primary_peers'], nodes - 1)
                    self.assertEqual(startup['first_tls_completed_before_epoch'], nodes - 1)
                    self.assertLess(startup['preconnect_us'], body['epoch_us'])
                    self.assertGreaterEqual(startup['observer_initialized_us'], body['epoch_us'])
                    self.assertGreaterEqual(startup['first_batch_us'], body['epoch_us'])
                    self.assertIsNone(startup['first_rejection_us'])
                timings = body.get('role_timing', {})
                for label in ('lane_vote_queue', 'lane_vote_permit', 'lane_vote_dispatch',
                              'lane_vote_verify', 'lane_vote_resume'):
                    if threshold:
                        self.assertGreater(timings[label][0], 0)
                        self.assertEqual(timings[label], hosts[i]['result']['origin_stages']['role_timing'][label])
                    else:
                        self.assertNotIn(label, timings)
            if threshold:
                self.assertIn(f'fixture/threshold-{i}/threshold-metrics.json',names)
                self.assertIn(f'fixture/observer-{i}/decisions.jsonl',names)
                self.assertGreater(hosts[i]['result']['native_verification']['distinct_decide_quorums'],0)
            archives.append(remote.native.native_cohort_store.ShardedArchive(root/'cohorts/index.json'))
        result=remote.native.reduce_archives(archives,cfg,base)
        self.assertEqual(result['cohort']['scheduled'],2002)
        self.assertGreater(result['cohort']['completed'],0)
        self.assertEqual(sum(h['result']['native_verification']['populations']['offered']
                             for h in hosts.values()),2002)
        (base/'acceptance.json').write_text(json.dumps({'status':'passed','build':build['identity'],
            'binary_sha256':build['binary']['sha256'],'scheduled':2002,'native_output':checked,'comparison_eligible':False},indent=2)+'\n')

if __name__=='__main__':unittest.main()

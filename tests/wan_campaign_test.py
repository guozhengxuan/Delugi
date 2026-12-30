"""Exercise all three WAN plans without creating a deployment or a host."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'benchmark')]
import campaign_adapters as adapters
import campaign_execute as engine
import compact_campaign as contract
import experiment_retention
from robustness import wan, wan_metrics, wan_publication, wan_silent


class WanCampaignTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        files = []
        for name in ('ordering', 'dissemination'):
            file = self.root/'protocol'/(name+'.tex')
            file.parent.mkdir(exist_ok=True)
            file.write_text(name)
            files.append(dict(path='protocol/'+file.name, bytes=len(name),
                              sha256=hashlib.sha256(name.encode()).hexdigest()))
        self.manifest = self.root/'spec.json'
        self.manifest.write_text(json.dumps(dict(schema=2, review_status='reviewed', files=files,
            wire_profile=contract.spec_provenance.RECOVERY_WIRE_PROFILE)))
        self.profile = wan.profile

    def params(self, scenario, **overrides):
        params = self.profile(scenario, **{'paper_repository': self.root, **overrides})
        params['specification']['manifest'] = str(self.manifest)
        return params

    def test_offline_export_and_pins(self):
        target = self.root/'export'
        with patch.object(wan, 'profile', self.params), patch.object(engine, 'Backend') as backend, \
                patch.object(engine, '_run_published') as runner:
            report = wan.generate(target, wan.PROTOCOLS, paper_repository=self.root)
            self.assertEqual([c['trials'] for c in report['campaigns']], [6,4,6])
            self.assertTrue(report['no_cloud_calls'] and report['no_ssh'])
            for name in wan.PROTOCOLS:
                data = json.loads((target/(name+'.resolved.json')).read_bytes())
                config = json.loads((target/(name+'.campaign.json')).read_bytes())
                self.assertEqual(data['plan'], contract.create_plan(config))
                self.assertFalse(data['comparison_eligible'])
                for arm in data['resolved']:
                    wan.check_arm(arm)
                    self.assertEqual(arm['effective']['timing']['Delta_ms'], 2000)
                    if arm['protocol'] == 'delugi':
                        self.assertEqual(arm['effective']['ordering_mode'], 'recovery')
                        self.assertEqual(arm['effective']['history_lag'], 3)
            with self.assertRaises(FileExistsError):
                wan.generate(target, ['loss'])
            (self.root/'protocol/ordering.tex').write_text('modified')
            with self.assertRaisesRegex(RuntimeError, 'Specification changed'):
                wan.generate(self.root/'second', ['loss'])
            self.assertFalse((self.root/'second').exists())
            backend.assert_not_called()
            runner.assert_not_called()

    def test_paired_publications_keep_all_origins_and_bind_trial(self):
        for name, seconds, window in [('loss',60,(15,35,0)), ('delay',30,(5,14,8000))]:
            plan, arms = wan.resolve(self.params(name))
            recorded = set()
            for trial, arm in zip(plan['trials'], arms, strict=True):
                e = arm['effective']
                test = e['publication_test']
                self.assertEqual(e['publication_trial_id'], trial['id'])
                self.assertEqual(e['duration'], dict(warmup_s=0, measure_s=seconds, drain_s=15))
                self.assertEqual((test['start_s'],test['end_s'],test['delay_ms']), window)
                self.assertEqual(test, trial['publication_test'])
                self.assertEqual((arm['case'],e['faulty_identities']), ('healthy',[]))
                self.assertEqual(arm['allocation']['honest_origins'], list(range(31)))
                row = engine.trial_row(trial, plan)
                self.assertEqual(row['case'], 'publication-'+name+('-control' if test['control'] else ''))
                recorded.add((arm['protocol'], test['control']))
                if arm['protocol'] == 'mysticeti-c':
                    self.assertEqual(engine.native_settings(arm)['publication_test'], test)
            self.assertEqual(recorded,{(p,control) for p in wan.PROTOCOLS[name] for control in (True,False)})
            with self.assertRaisesRegex(ValueError, 'explicit publication'):
                adapters.resolve(plan['config'], 'delugi', 31, 3100)
            with self.assertRaisesRegex(ValueError, 'remote benchmark'):
                adapters.local_command(arms[0], {}, self.root)

    def test_no_mismatched_controls_or_sweeps(self):
        for update in (
            lambda b: b['schedule'][1].update(publication_test=b['schedule'][0]['publication_test']),
            lambda b: b['schedule'][0]['publication_test'].update(early_peer=3),
            lambda b: b['schedule'][0]['publication_test'].update(sender=4),
            lambda b: b['schedule'][1].update(rate=100),
            lambda b: b['schedule'][0]['publication_test'].update(delay_ms=10001),
            lambda b: b.update(drain=5),
            lambda b: b.update(rate=[100,200]),
        ):
            params = self.params('delay')
            update(params['bench'])
            with self.assertRaises(ValueError):
                wan.resolve(params)
        for options in (dict(causal_trace=None), dict(ordering_mode='recovery_timers'), dict(history_lag=4)):
            params = self.params('delay')
            params['node']['protocol_options']['delugi'].update(options)
            with self.assertRaises(ValueError):
                wan.resolve(params)
        params = self.params('loss')
        params['node']['Delta_ms'] = [100,200]
        with self.assertRaises(ValueError):
            wan.resolve(params)

    def test_silence_static_first_identity_and_timer_relationships(self):
        _, arms = wan.resolve(self.params('silence', delta_ms=1100))
        self.assertEqual(len(arms), 6)
        for arm in arms:
            p, e = arm['protocol'], arm['effective']
            self.assertIs(e['silent_window'], True)
            expected = [int(p == 'simpleit-mempool')] if arm['case'] != 'healthy' else []
            self.assertEqual(e['faulty_identities'], expected)
            self.assertEqual(arm['allocation']['honest_origins'], [i for i in range(31) if i not in expected])
            key, multiplier = {
                'delugi':('mute_ms',2), 'commit-moonshot':('view_timeout_ms',3),
                'simpleit-mempool':('round_timeout_ms',8)}[p]
            self.assertEqual(e['timing'][key], 1100*multiplier)
        for p,opts in [('commit-moonshot',dict(view_timeout_multiplier=2)),
                       ('commit-moonshot',dict(dissemination='simpleit')),
                       ('simpleit-mempool',dict(round_timeout_multiplier=5))]:
            params = self.params('silence')
            params['node']['protocol_options'][p].update(opts)
            with self.assertRaises(ValueError):
                wan.resolve(params)

    def test_reject_before_rpc_on_arm_drift_or_deferred_verification(self):
        plan, arms = wan.resolve(self.params('loss'))
        with patch.object(engine, '_run_published') as runner, patch.object(engine, 'Backend') as backend:
            with self.assertRaisesRegex(ValueError, 'live collection'):
                engine.execute(plan, dict(offline_verifiers={'d':1}), self.root,
                               backend_factory=backend, validate=lambda *_: {})
            with self.assertRaisesRegex(ValueError, 'live collection'):
                engine.run_published(arms[0],{},self.root,{},defer_verification=True)
            for change in (lambda a:a['effective'].pop('publication_test'),
                           lambda a:a['effective']['publication_test'].update(seed=20),
                           lambda a:a.update(trial_id=arms[1]['trial_id'])):
                arm = copy.deepcopy(arms[0])
                change(arm)
                with self.assertRaises(ValueError):
                    engine.run_published(arm,{},self.root,{})
            backend.assert_not_called()
            runner.assert_not_called()

    def test_success_requires_verified_exposure_and_retained_metrics(self):
        _, arms = wan.resolve(self.params('loss'))
        arm = arms[-1]
        proof, metrics = dict(test='verified'), dict(files=['windows.csv'])
        result = dict(status='completed', publication_evidence=proof)
        with patch.object(engine, '_run_published', return_value=result), \
                patch.object(wan_publication, 'verify', return_value=proof) as verify, \
                patch.object(wan_metrics, 'export', return_value=metrics) as export, \
                patch.object(wan_metrics, 'verify') as check:
            report = engine.run_published(arm,{},self.root,{},persist_result=False)
            self.assertEqual(report['publication_metrics'], metrics)
            export.assert_called_once_with(self.root, arm, report)
            verify.assert_called_once_with(self.root/'publication',arm['effective']['publication_test'],31,'mysticeti-c')
            wan.check_evidence(arm, report, self.root)
            check.assert_called_once_with(self.root, arm, report)
            verify.return_value = dict(test='changed')
            with self.assertRaisesRegex(ValueError, 'ledgers'):
                wan.check_evidence(arm, report, self.root)
        _, arms = wan.resolve(self.params('silence'))
        with patch.object(engine,'_run_published',return_value={'status':'passed'}), \
                patch.object(wan_silent,'analyze',return_value=dict(rounds=[1,2,3])) as analyze:
            report = engine.run_published(arms[0],{},self.root,{},persist_result=False)
            self.assertEqual(report['silent_evidence']['rounds'], [1,2,3])
            analyze.return_value = {}
            with self.assertRaisesRegex(ValueError, 'observers'):
                wan.check_evidence(arms[0], report, self.root)

    def test_retention_keeps_journals_but_retires_secrets_and_databases(self):
        preserve = ['replicas/node-1/latency-trace.json','host-0/cohorts/requests-0001.json',
                    'causal-traces/replica-1.json','observer-0/output.jsonl','host-2/cohort.jsonl',
                    'host-0/host-events.jsonl','host-1/fixture/observer-1/decisions.jsonl']
        remove = ['private-keys/key-0.json','private-keys/output.jsonl','db/LOG']
        for name in preserve + remove + ['publication/replica-0.csv']:
            path = self.root/name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text('{}')
        report = self.root/'result.json'
        report.write_text('{"status":"completed"}')
        result = experiment_retention.finish(self.root,report=report,
            sha256=hashlib.sha256(report.read_bytes()).hexdigest(),keep_measurements=True)
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['measurements_retained'], len(preserve))
        self.assertTrue(all((self.root/n).exists() for n in preserve+['publication/replica-0.csv']))
        self.assertFalse(any((self.root/n).exists() for n in remove))

    def test_replay_after_retention_rejects_changed_publication_metrics(self):
        # Synthetic worker journals exercise the actual dispatch, loss verifier,
        # metrics exporter, retention and resume without invoking SSH.
        params = self.params('loss',nodes=4,rate=8)
        bench = params['bench']
        bench.update(protocols=['raptr'],schedule=[a for a in bench['schedule'] if a['protocol']=='raptr'])
        plan,_ = wan.resolve(params)

        def worker(arm, hosts, path, *_args, **_kwargs):
            test = arm['effective']['publication_test']
            pub = path/'publication'
            pub.mkdir(parents=True)
            recipe = wan_publication.schedule(test,4,'raptr')
            (pub/'schedule.txt').write_bytes(recipe)
            offsets = list(map(int, recipe.splitlines()[1].split()))
            evidence = {}
            for i in range(4):
                peers = [j for j in range(4) if j!=i]
                publication, release = wan_publication.names(i)
                (pub/release).write_text('elapsed_us,peer,key\n')
                with (pub/publication).open('w') as handle:
                    handle.write('elapsed_us,sequence,peer,kind,bytes,omitted,key,txs,delay_us,target\n')
                    for j in range(102):
                        lost = int(not test['control'] and i==0 and j%100 == offsets[j//100])
                        handle.write(f'{15000000+j},{j},{peers[j%3]},QS_BATCH,25,{lost},'
                                     f'key-{j//3},1,0,{int(i==0 and j<3)}\n')
                node = path/'replicas'/f'node-{i}'
                node.mkdir(parents=True)
                (node/'final.json').write_text(json.dumps(dict(body=dict(status='completed',id=i,epoch_us=0))))
                (node/'requests.jsonl').write_text(''.join(
                    json.dumps(dict(admitted_us=t,first_materialized_us=t+10))+'\n'
                    for t in range(0,60000000,500000)))
                for item in node.iterdir():
                    evidence[str(item)] = dict(sha256=wan_publication.file_hash(item))
            return dict(status='completed',correct_replicas=list(range(4)),evidence=evidence,
                        publication_evidence=wan_publication.verify(pub,test,4,'raptr'))

        class Local:
            def __init__(self, *_): pass
            def acquire(self, n): pass
            def remaining(self, n): return 3600
            def publish(self, n, protocol): pass
            def release(self, n): return {'closed':True}
            def run(self, arm, directory):
                return engine.run_published(arm,{},directory,{},persist_result=False)

        root = self.root/'replay'
        def replay():
            return engine.execute(plan,{},root,backend_factory=Local,validate=lambda *_:{})
        with patch.object(engine,'_run_published',side_effect=worker) as rpc:
            state = replay()
            self.assertEqual(state['status'], 'completed', state.get('error'))
            self.assertEqual(replay()['status'],'completed')
            self.assertEqual(rpc.call_count,2)
            arm = root/'trials'/plan['trials'][0]['id']
            self.assertTrue((arm/'replicas/node-0/requests.jsonl').is_file())
            (arm/'publication-metrics/windows.csv').write_text('changed')
            with self.assertRaisesRegex(ValueError, 'publication metrics'):
                replay()
            self.assertEqual(rpc.call_count,2)


if __name__ == '__main__':
    unittest.main()

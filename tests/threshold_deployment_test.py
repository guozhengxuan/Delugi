"""Check the same signature and consensus settings from plans through replay."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import campaign_adapters as adapters
import campaign_execute
import campaign_plot
import remote_native as remote
import run_simpleit_local
from run_sweep import parameters
import sweep_results
from baselines import autobahn_threshold as auth, simpleit_remote


class ThresholdDeployment(unittest.TestCase):
    def setUp(self):
        self.config = parameters(json.loads((ROOT/'benchmark/configs/sweep.parameters.json').read_bytes()))
        self.config.update(protocols=['simpleit-mempool','autobahn','autobahn-blips'],committees=[4,6,7,10,20,50])
        self.options = self.config['protocol_options'] = {
            name:self.config['protocol_options'][name] for name in self.config['protocols']}

    def test_local_and_remote_controls(self):
        for p, options in self.options.items():
            mempool = p=='simpleit-mempool'
            for n in self.config['committees']:
                for fast in ([False] if mempool else [True,False]):
                    options.update(use_fast_path=fast,threshold_signatures=True)
                    r = adapters.resolve(self.config,p,n,1000)
                    argv = adapters.local_command(r,{'source_build_receipt':'r'},'/tmp/unused')
                    self.assertIn('--fast-path' if fast else '--no-fast-path',argv)
                    self.assertIn('--threshold-signatures',argv)
                    self.assertEqual('--threshold-lanes-only' in argv,mempool)
                    settings = campaign_execute.native_settings(r)
                    settings.pop('network')
                    cfg = remote.native.settings(settings,n,p)
                    self.assertIs(cfg['use_fast_path'],fast)
                    self.assertIs(cfg['threshold_signatures'],True)
                    if mempool:
                        self.assertIs(cfg['threshold_lanes_only'],True)
                        self.assertEqual(r['effective']['ordering_rbc'],'opt-rbc')
                        self.assertEqual(r['effective']['timing']['round_timeout_ms'],8*cfg['bound_ms'])
                        self.assertNotIn('fast_path_ms',r['effective']['timing'])
                    else:
                        self.assertNotIn('threshold_lanes_only',cfg)
                        self.assertEqual(cfg['view_timeout_ms'],cfg['bound_ms'])

    def test_invalid_controls_and_legacy_artifacts_are_rejected(self):
        for p in self.options:
            for bad in [1,0,None,'false']:
                self.options[p] = {'use_fast_path':bad}
                with self.assertRaises(ValueError):
                    adapters.resolve(self.config,p,10,1000)
                with self.assertRaises(ValueError):
                    remote.native.settings(dict(warmup=0,use_fast_path=bad),4,p)
            self.options[p] = {}
        p = 'simpleit-mempool'
        for invalid in (dict(use_fast_path=True), dict(threshold_lanes_only=True),
                        dict(threshold_signatures=1),dict(threshold_signatures=True,threshold_lanes_only=False)):
            self.options[p] = invalid
            with self.assertRaises(ValueError):
                adapters.resolve(self.config,p,10,1000)
            with self.assertRaises(ValueError):
                remote.native.settings(dict(warmup=0,**invalid),4,p)
        self.options[p] = dict(threshold_signatures=True)
        with self.assertRaisesRegex(ValueError,'unified'):
            adapters.local_command(adapters.resolve(self.config,p,4,100),{'build_receipt':'r'},'/tmp/unused')
        with self.assertRaisesRegex(ValueError,'unified'):
            campaign_execute.validate_artifacts(dict(protocols=[p],protocol_options=self.options),{p:{'archive':'unused'}})

    def test_distinct_lane_selection_requires_all_three_threshold_operations(self):
        digest = "a" * 64
        for n in (6, 7, 20, 50):
            run = dict(case='healthy', nodes=n, threshold_lanes_only=True, threshold_public_sha256=digest)
            distinct = n != 50 and n - (n - 1) // 3 != 2 * ((n - 1) // 3) + 1
            phases = {phase: dict.fromkeys(auth.OPS, int(phase in ('availability', 'prepare')
                                                         or phase == 'fast' and distinct))
                      for phase in auth.PHASES}
            counters = {str(i): dict(schema='autobahn-threshold-v1', signer=f'{i:064x}',
                                     public_sha256=digest, phases=phases) for i in range(n)}
            run_simpleit_local.summarize_threshold(counters, run)
            if n == 50:
                phases['fast']['sign'] = 1
                with self.assertRaisesRegex(ValueError, 'legacy 33-share'):
                    run_simpleit_local.summarize_threshold(counters, run)
            if distinct:
                for op in auth.OPS:
                    with self.subTest(n=n, op=op):
                        phases['fast'][op] = 0
                        with self.assertRaisesRegex(ValueError, 'fast ' + op):
                            run_simpleit_local.summarize_threshold(counters, run)
                        phases['fast'][op] = 1

    def test_lane_replay_checks_coverage_scope_and_operation_counts(self):
        p = 'simpleit-mempool'
        row = dict(protocol=p,case='healthy',nodes=4)
        policy = dict(threshold_signatures=True)
        digest = 'a'*64
        phases = {phase:dict.fromkeys(auth.OPS,int(phase in ('availability','prepare'))) for phase in auth.PHASES}
        counters = {str(i):dict(schema='autobahn-threshold-v1',signer=f'{i:064x}',
                              public_sha256=digest,phases=copy.deepcopy(phases)) for i in range(4)}
        run = dict(row,**simpleit_remote.profile(policy),threshold_public_sha256=digest)
        summary = run_simpleit_local.summarize_threshold(counters,run)
        trial = dict(run,threshold_metrics=summary,status='completed',cohort=dict(scheduled=1,
                     admitted=1,completed=1,window={}))
        sweep_results.check_controls(trial,row,policy)
        with tempfile.TemporaryDirectory() as directory:
            manifest = dict(status='completed',run=dict(run,variant=p),threshold_metrics=summary,
                            reduction={'metrics':trial['cohort']})
            (Path(directory)/'manifest.json').write_text(json.dumps(manifest))
            local = sweep_results.local_result(p,directory)
            sweep_results.check_controls(local,row,policy)
            metrics = sweep_results.metrics(local,row)
            self.assertIs(metrics['threshold_lanes_only'],True)
            self.assertEqual(metrics['threshold_combine_lower_bound'],8)
        for override in (dict(threshold_lanes_only=False),dict(use_fast_path=True),dict(signature_mode='native'),
                         dict(threshold_public_sha256='b'*64),dict(threshold_metrics={})):
            with self.assertRaises(ValueError):
                sweep_results.check_controls(dict(trial,**override),row,policy)
        with self.assertRaises(ValueError):
            sweep_results.check_controls(trial,row,{})
        incomplete = copy.deepcopy(trial)
        del incomplete['threshold_metrics']['by_replica']['1']
        with self.assertRaisesRegex(ValueError,'every running validator'):
            sweep_results.check_controls(incomplete,row,policy)
        silent = dict(row,case='silent-first-leader')
        incomplete['threshold_metrics']=run_simpleit_local.summarize_threshold(
            incomplete['threshold_metrics']['by_replica'],dict(run,**silent))
        sweep_results.check_controls(incomplete,silent,policy)
        with self.assertRaises(ValueError):
            sweep_results.check_controls(incomplete,row,policy)
        summary['totals']['combine']+=1
        with self.assertRaisesRegex(ValueError,'summary changed'):
            sweep_results.check_controls(trial,row,policy)

    def test_fast_and_slow_series_cannot_be_pooled(self):
        for p in ('autobahn','autobahn-blips'):
            current = dict(protocol=p,status='completed',nodes=4,case='healthy',phase='coarse',
                           rate=100,goodput_tps=100,use_fast_path=False,
                           slot_counts=[dict(id=0,fast_slots=0,slow_slots=10,complete_slots=10)])
            sweep_results.check_controls(current,current,dict(use_fast_path=False))
            for requested in ({},dict(use_fast_path=True)):
                with self.assertRaises(ValueError):
                    sweep_results.check_controls(current,current,requested)
            current['slot_counts'][0].update(fast_slots=1,slow_slots=9)
            with self.assertRaisesRegex(ValueError,'disabled fast path'):
                sweep_results.check_controls(current,current,dict(use_fast_path=False))
            rows=[current,dict(current,use_fast_path=True)]
            with self.assertRaises(ValueError):sweep_results.grouped(rows)
            with self.assertRaises(ValueError):campaign_plot._signature_label(p,rows)
        p='simpleit-mempool'
        rows=[dict(protocol=p,status='completed',**simpleit_remote.profile(dict(threshold_signatures=b)))
              for b in (True,False)]
        self.assertIn('lane BLS',campaign_plot._signature_label(p,rows[:1]))
        with self.assertRaises(ValueError):campaign_plot._signature_label(p,rows)


if __name__=='__main__':unittest.main()

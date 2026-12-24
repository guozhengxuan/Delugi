import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import campaign_adapters as adapters

class Adapters(unittest.TestCase):
    def test_committee_matrix_matches_native_controls_before_provisioning(self):
        from campaign_execute import NATIVE, native_settings
        shared = [*range(4, 32, 3), 50]
        supported = {'delugi': shared, 'raptr': shared, 'commit-moonshot': [*range(4, 50, 3), 50]}
        for p in adapters.contract.ALL_PROTOCOLS:
            config = copy.deepcopy(self.config)
            config.update(protocols=[p], protocol_options={p: {'max_block_txs': 128} if p == 'commit-moonshot' else {}})
            config['specification']['manifest'] = 'provenance/spec-2026-12-18-n50.json'
            sizes = supported.get(p, list(range(4, 51)))
            self.assertEqual(adapters.capabilities(p)['committee_sizes'], sizes)
            for n in range(3, 52):
                with self.subTest(p=p, n=n):
                    config['committees'] = [n]
                    if n not in sizes:
                        with self.assertRaises(ValueError):
                            adapters.contract.validate(config)
                        continue
                    resolved = adapters.resolve(config, p, n, 101)
                    roles = ({'binary': 'node', 'build_receipt': 'receipt'} if p in ('delugi', 'raptr')
                             else {'source_build_receipt': 'receipt'})
                    argv = adapters.local_command(resolved, roles, '/tmp/diagnostic')
                    self.assertEqual(argv[argv.index('--nodes') + 1], str(n))
                    if p in (*NATIVE, 'autobahn-blips'):
                        cfg = native_settings(resolved)
                        self.assertEqual(cfg['rate'], 101)
                        self.assertEqual(len(resolved['allocation']['counts']), n)
        mixed = copy.deepcopy(self.config)
        mixed.update(committees=[7, 13, 19, 31])
        adapters.contract.validate(mixed)
        for invalid in ([7, 7], [7, 20], [34], [7.0], [True]):
            with self.assertRaises(ValueError):
                adapters.contract.validate(dict(mixed, committees=invalid))

    def test_recovery_timers_are_recorded_and_passed_to_the_local_runner(self):
        config=json.loads((ROOT/'benchmark/configs/compact-campaign.native-services.json').read_text())
        legacy=json.loads((ROOT/'benchmark/configs/compact-campaign.legacy.json').read_text())
        old=adapters.resolve(legacy,'delugi',50,100)
        self.assertEqual(old['effective']['timing']['round_timer_ms'],700)
        self.assertEqual(old['effective']['ordering_mode'],'canonical')
        self.assertEqual(config['specification']['manifest'],'provenance/spec-2026-12-17.json')
        self.assertEqual(config['protocol_options']['delugi'].pop('ordering_mode'),'recovery')
        default=adapters.resolve(config,'delugi',10,100)
        self.assertEqual(default['effective']['ordering_mode'],'recovery')
        self.assertEqual(default['effective']['history_lag'],3)
        self.assertEqual(default['effective']['exclusion'],'strict_and_mixed')
        config['committees']=[10,50]
        config['specification']['manifest']='provenance/spec-2026-12-12.json'
        for mode in ('recovery_timers','recovery_strict','recovery'):
            config['protocol_options']['delugi']['ordering_mode']=mode
            result=adapters.resolve(config,'delugi',10,100)
            timing=result['effective']['timing']
            self.assertEqual([timing[name+'_ms'] for name in ('progress_catchup','mute','catchup','missing_proposal','round_timer')],
                             [100,200,300,400,500])
            command=adapters.local_command(result,{'binary':'/fixed/node','build_receipt':'/fixed/receipt'},'/tmp/diagnostic')
            self.assertEqual(command[command.index('--ordering-mode')+1],mode)
            with self.assertRaisesRegex(ValueError,'3f'):
                adapters.resolve(config,'delugi',50,100)
        config['protocol_options']['delugi']['ordering_mode']='unknown'
        with self.assertRaisesRegex(ValueError,'ordering mode'):
            adapters.resolve(config,'delugi',10,100)

    def test_trace_settings_and_retired_report_options(self):
        config=json.loads((ROOT/'benchmark/configs/compact-campaign.native-services.json').read_text())
        config['protocol_options']['delugi'].update(causal_trace={'detail_stride':1,'max_events':200000})
        result=adapters.resolve(config,'delugi',10,100)
        self.assertEqual(result['effective']['causal_trace']['detail_stride'],1)
        command=adapters.local_command(result,{'binary':'/fixed/node','build_receipt':'/fixed/receipt'},'/tmp/diagnostic')
        self.assertIn('--causal-trace',command)
        self.assertNotIn('--report-schedule',command)
        with self.assertRaisesRegex(ValueError,'unreviewed'):
            old=copy.deepcopy(config);old['protocol_options']['delugi']['report_schedule']='admission'
            adapters.resolve(old,'delugi',10,100)
        config['protocol_options']['delugi']['causal_trace']['max_events']=0
        with self.assertRaises(ValueError):adapters.resolve(config,'delugi',10,100)
    def test_in_tree_disruption_keeps_its_own_reference_and_local_command(self):
        config=copy.deepcopy(self.config)
        config['protocols']=['autobahn','autobahn-blips']
        config['protocol_options']={p:{} for p in config['protocols']}
        self.assertEqual(adapters.resolve(config,'autobahn-blips',4,100)['source'],
                         adapters.contract.UPSTREAMS['autobahn-blips'])
        for profile in config['protocols']:
            resolved=adapters.resolve(config,profile,4,100,'silent-first-leader',local_ports=True)
            command=adapters.local_command(resolved,{'source_build_receipt':'/archive/build.json'},'/tmp/out')
            self.assertEqual('--disruption-artifact' in command,profile=='autobahn-blips')
            self.assertIn('--silent-first-leader',command)
            self.assertIn('--source-build-receipt',command)
        self.assertEqual(resolved['source'][1], '9e8ab2f79ab1c4509620347bcd122c878981168d')

    def test_autobahn_fast_grace_maps_to_both_native_profiles(self):
        config=copy.deepcopy(self.config)
        config['protocols']=['autobahn','autobahn-blips']
        config['protocol_options']={profile:{} for profile in config['protocols']}
        receipt={'source_build_receipt':'/archive/build.json'}
        for profile in config['protocols']:
            for case in ('healthy','silent-first-leader'):
                for bound,override,expected in ((100,None,25),(1000,None,250),(1,None,1),(100,100,100),(100,17,17)):
                    with self.subTest(profile=profile,case=case,bound=bound,override=override):
                        config['timing']['Delta_ms']=bound
                        config['protocol_options'][profile]={} if override is None else {'fast_path_timeout_ms':override}
                        resolved=adapters.resolve(config,profile,4,100,case,local_ports=True)
                        timing=resolved['effective']['timing']
                        self.assertEqual((timing['timeout_ms'],timing['fast_path_ms']),(bound,expected))
                        command=adapters.local_command(resolved,receipt,'/tmp/out')
                        self.assertEqual(command[command.index('--fast-path-timeout-ms')+1],str(expected))
            for invalid in (False, 0, -1, 60001, 1.5):
                config['protocol_options'][profile]={'fast_path_timeout_ms':invalid}
                with self.assertRaisesRegex(ValueError,'fast_path_timeout_ms'):
                    adapters.resolve(config,profile,4,100,local_ports=True)

    def test_autobahn_view_timer_is_independent_in_both_local_runners(self):
        from baselines import autobahn
        config=self.config
        config['timing']['Delta_ms']=200
        config['protocols']=['autobahn','autobahn-blips']
        config['protocol_options']={p:{} for p in config['protocols']}
        receipt={'source_build_receipt':'/archive/build.json'}
        for profile in config['protocols']:
            for case in ('healthy','silent-first-leader'):
                for options,expected,grace in (({},200,50),({'view_timeout_ms':2000},2000,50),
                        ({'view_timeout_ms':1,'fast_path_timeout_ms':17},1,17),
                        ({'view_timeout_ms':2**64-1},2**64-1,50)):
                    with self.subTest(profile=profile,case=case,options=options):
                        config['protocol_options'][profile]=options
                        resolved=adapters.resolve(config,profile,4,100,case,local_ports=True)
                        self.assertEqual(resolved['effective']['timing'],{
                            'Delta_ms':200,'timeout_ms':expected,'fast_path_ms':grace,
                            'repair_retry_ms':200,'car_ms':200})
                        command=adapters.local_command(resolved,receipt,'/tmp/out')
                        args=autobahn.argument_parser().parse_args(command[2:])
                        self.assertEqual((args.bound_ms,autobahn.view_timeout_ms(args),
                                          args.fast_path_timeout_ms),(200,expected,grace))

    def test_autobahn_view_timer_reaches_native_parameters(self):
        import base64
        import campaign_execute
        import tempfile
        native=campaign_execute.remote_native.native
        def generate_key(argv,**kwargs):
            path=Path(argv[-1])
            index=int(path.stem.split('-')[-1])
            path.write_text(json.dumps({'name':base64.b64encode(bytes([index])*32).decode()}))
            return subprocess.CompletedProcess(argv,0,'','')
        for profile in ('autobahn','autobahn-blips'):
            for options,expected in (({},100),({'view_timeout_ms':1000},1000)):
                with self.subTest(profile=profile,options=options),tempfile.TemporaryDirectory() as root:
                    if profile=='autobahn':
                        self.config['protocol_options'][profile]=options
                        resolved=adapters.resolve(self.config,profile,10,100,'silent-first-leader')
                        values=campaign_execute.native_settings(resolved)
                        values.pop('network')
                        self.assertEqual(values['view_timeout_ms'],expected)
                    else:
                        # BLIP is available for direct placement outside compact remote campaigns.
                        values=dict(options,bound_ms=100)
                    cfg=native.settings(values,10,profile)
                    native.generate(profile,root,[f'10.0.0.{i+1}' for i in range(10)],
                                    {'node':'/fixed/node'},cfg,'a'*32,run=generate_key)
                    params=json.loads((Path(root)/'fixture/parameters.json').read_text())
                    self.assertEqual((params['timeout_delay'],params['fast_path_timeout'],
                                      params['car_timeout'],params['sync_retry_delay']),(expected,25,100,100))

    def test_autobahn_view_timer_requires_positive_u64_milliseconds(self):
        import campaign_execute
        native=campaign_execute.remote_native.native
        self.config['protocols']=['autobahn','autobahn-blips']
        self.config['protocol_options']={p:{} for p in self.config['protocols']}
        for profile in self.config['protocols']:
            for value in (True,False,0,-1,2**64,1.5,'100'):
                with self.subTest(profile=profile,value=value):
                    options={'view_timeout_ms':value}
                    self.config['protocol_options'][profile]=options
                    with self.assertRaisesRegex(ValueError,'view_timeout_ms'):
                        adapters.resolve(self.config,profile,4,100,local_ports=True)
                    with self.assertRaisesRegex(ValueError,'view_timeout_ms'):
                        native.settings(options,4,profile)

    def test_local_moonshot_uses_paper_committee_and_leader_zero(self):
        conf=copy.deepcopy(self.config)
        conf['protocols']=['commit-moonshot']
        conf['protocol_options']={'commit-moonshot':{'max_block_txs':64,'max_wire_bytes':262144,
                                                     'transport':{'connect_timeout_ms':417}}}
        receipt={'source_build_receipt':'/bundle/build-receipt.json'}
        self.assertEqual(adapters.resolve(conf,'commit-moonshot',4,100)['effective']['committee']['quorum'],3)
        run=adapters.resolve(conf,'commit-moonshot',4,100,'silent-first-leader',local_ports=True)
        self.assertEqual(run['effective']['committee'],{'nodes':4,'f':1,'quorum':3})
        self.assertEqual(run['effective']['timing']['view_timeout_ms'],300)
        self.assertEqual(run['allocation']['honest_origins'],[1,2,3])
        cmd=adapters.local_command(run,receipt,'/tmp/out',nodes=4,seconds=3)
        self.assertEqual(cmd[cmd.index('--max-block-txs')+1],'64')
        self.assertEqual(cmd[cmd.index('--max-wire-bytes')+1],'262144')
        self.assertEqual(json.loads(cmd[cmd.index('--transport-json')+1])['connect_timeout_ms'],417)
        self.assertEqual(cmd[cmd.index('--case')+1],'silent-first-leader')
        extended=adapters.resolve(conf,'commit-moonshot',50,100,local_ports=True)
        self.assertEqual(extended['effective']['committee'],{'nodes':50,'f':16,'quorum':34})
        self.assertIn('experimental',extended['effective']['implementation'])
        with self.assertRaisesRegex(ValueError,'case'):
            adapters.resolve(conf,'commit-moonshot',4,100,'missing-data',local_ports=True)
        conf['proposal_budget']['max_payload_refs']=10
        with self.assertRaisesRegex(ValueError,'proposal reference cap'):
            adapters.resolve(conf,'commit-moonshot',4,100,local_ports=True)

    def test_source_owned_mysticeti_faults_match_native_omission_semantics(self):
        opts = {'source_build_receipt': '/bundles/mysticeti/build-receipt.json'}
        run = adapters.resolve(self.config, 'mysticeti-c', 4, 100, 'missing-data', local_ports=True)
        cmd = adapters.local_command(run, opts, '/tmp/out', seconds=3, drain=2)
        self.assertIn('--source-build-receipt', cmd)
        self.assertIn('--omit-replica', cmd)
        self.assertEqual(cmd.count('--publish-to-replica'), 2)
        local = copy.deepcopy(self.config)
        local['fault_cases'].append('finite-missing-data')
        local['protocol_options']['mysticeti-c'].update(data_omission={'after_ms':200,'duration_ms':1000},enable_synchronizer=True)
        finite=adapters.resolve(local,'mysticeti-c',4,100,'finite-missing-data',local_ports=True)
        args=adapters.local_command(finite,opts,'/tmp/out',seconds=60)
        self.assertEqual(finite['allocation']['honest_origins'], [1,2,3])
        self.assertEqual(finite['effective']['native_block_fetch'], {'enable_synchronizer':True,'paper_default':False,'periodic_fetch_strategy_runs':False})
        self.assertEqual(args[args.index('--native-synchronizer-setting')+1], 'true')
        self.assertEqual(args[args.index('--omission-after')+1],'0.2')
        self.assertEqual(args[args.index('--omission-seconds')+1],'1.0')
        with self.assertRaises(ValueError):
            adapters.resolve(local,'mysticeti-c',4,100,'finite-missing-data')
        silence = adapters.resolve(self.config,'mysticeti-c',4,100,'silent-first-leader',local_ports=True)
        with self.assertRaises(ValueError):
            adapters.local_command(silence, opts, '/tmp/out')
    def setUp(self):
        self.config=json.loads((ROOT/'benchmark/configs/compact-campaign.native-services.json').read_text())
        self.config['committees']=[10,50]  # Include the legacy comparator resource envelope.
    def test_all_native_profiles_have_identical_honest_population_and_windows(self):
        for n in (4,10,50):
            for p in adapters.contract.PROTOCOLS:
                c=self.config if n!=50 else json.loads((ROOT/'benchmark/configs/compact-campaign.legacy.json').read_text())
                r=adapters.resolve(c,p,n,1001)
                self.assertEqual(sum(r['allocation']['counts']),60060)
                self.assertEqual(r['effective']['duration'],{'warmup_s':0,'measure_s':60,'drain_s':15})
                self.assertEqual(r['effective']['network'],{'added_one_way_delay_ms':10,'validator_egress_mbps':100})
                self.assertEqual(r['effective']['timing']['Delta_ms'],100)
                self.assertFalse(r['comparison_eligible'])
    def test_unsupported_and_unknown_parameters_fail_instead_of_being_ignored(self):
        for p in adapters.contract.PROTOCOLS:
            for field in ('useful_bytes','max_payload_refs'):
                c=copy.deepcopy(self.config);c['proposal_budget'][field]=64
                with self.assertRaisesRegex(ValueError,'does not enforce'):adapters.resolve(c,p,50,4000)
            c=copy.deepcopy(self.config);c['protocol_options'][p]={'unknown':1}
            with self.assertRaisesRegex(ValueError,'unreviewed'):adapters.resolve(c,p,50,4000)
    def test_raptr_overrides_are_labeled_and_reach_the_native_runner(self):
        self.config['protocol_options']['raptr']={}
        base=adapters.resolve(self.config,'raptr',4,32000)
        self.assertIn('defaults',base['effective']['batching']['policy'])
        options={'quorum_store':{'sender_max_num_batches':3,'sender_max_total_txns':1500,
                                 'opt_qs_minimum_batch_age_usecs':0},
                 'scheduling':{'disable_lifo_slot':True,'offload_publication':False},
                 'output_verification':{'parallel':True,'min_batch_txns':64},
                 'network_pipeline':{'split_streams':False,'parallel_verification':True}}
        self.config['protocol_options']['raptr']=options
        row=adapters.resolve(self.config,'raptr',4,32000)
        batching=row['effective']['batching']
        self.assertIn('overrides',batching['policy'])
        self.assertEqual(batching['overrides'],options['quorum_store'])
        command=adapters.local_command(row,{'binary':'node','build_receipt':'receipt'},'/tmp/out')
        self.assertEqual(json.loads(command[command.index('--node-options-json')+1]),options)

    def test_native_header_timeout_is_not_mislabeled_as_batch_wait(self):
        for p in ('simpleit-mempool','simpleit-dispersed'):
            r=adapters.resolve(self.config,p,50,4000)
            self.assertIsNone(r['effective']['batching']['max_wait_ms'])
            self.assertEqual(r['effective']['native_parameters']['max_header_delay'],100)
            c=copy.deepcopy(self.config);c['batching']['max_wait_ms']=5
            with self.assertRaisesRegex(ValueError,'maximum wait'):adapters.resolve(c,p,50,4000)
    def test_every_healthy_command_is_accepted_by_its_real_argument_parser(self):
        from baselines import mysticeti,autobahn
        for p in adapters.contract.PROTOCOLS:
            r=adapters.resolve(self.config,p,10,4000)
            artifact={'binary':'/fixed/node','build_receipt':'/fixed/receipt'} if p in ('delugi','raptr') else {'build_receipt':'/fixed/receipt'} if p.startswith('simpleit') else {}
            command=adapters.local_command(r,artifact,'/tmp/campaign-fixture',nodes=4,seconds=3,drain=2)
            if p in ('autobahn','mysticeti-c'):
                parser=(autobahn if p=='autobahn' else mysticeti).argument_parser()
                parsed=parser.parse_args(command[2:]);self.assertEqual(parsed.rate,4000);self.assertEqual(parsed.nodes,4)
            else:
                result=subprocess.run(command+['--help'],capture_output=True,text=True,timeout=10)
                self.assertEqual(result.returncode,0,result.stderr)

if __name__=='__main__':unittest.main()

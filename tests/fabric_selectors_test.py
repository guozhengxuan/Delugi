"""Run the Fabric parser against disposable settings. Never touch a provider."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'benchmark'))
from bench import config, remote


class Selectors(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        paper = self.root / 'paper'
        (paper / 'protocol').mkdir(parents=True)
        files = []
        for name in ('ordering', 'dissemination'):
            path = paper / 'protocol' / (name + '.tex')
            path.write_text(name)
            files.append(dict(path=str(path.relative_to(paper)), bytes=len(name),
                              sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
        spec = self.root / 'spec.json'
        spec.write_text(json.dumps(dict(schema=2, review_status='reviewed', files=files,
            wire_profile=config.campaign.spec_provenance.RECOVERY_WIRE_PROFILE)))
        params = config.read(ROOT / 'benchmark/parameters.shared-1gbps.example.json')
        params['specification'] = dict(manifest=str(spec), paper_repository=str(paper))
        self.params = self.root / 'parameters.json'
        self.params.write_text(json.dumps(params))
        self.original = self.params.read_bytes()
        settings = config.read(ROOT / 'benchmark/settings.example.json')
        settings['testbeds'] = {str(n): dict(settings['testbeds']['4'], inventory=f'unused-{n}.json')
                                for n in (7, 10, 20)}
        self.settings = self.root / 'settings.json'
        self.settings.write_text(json.dumps(settings))

    def selected(self, **options):
        return config.select_parameters(self.params, **options)

    def test_files_are_immutable_and_plan_identity_uses_effective_arguments(self):
        rates = list(range(100, 1701, 100))
        selected = self.selected(protocols='delugi, raptr', nodes='7,10',
                                 rate=','.join(map(str, rates)), tx_size='700')
        obj = remote.Bench(self.settings, selected)
        self.assertEqual((obj.plan['trial_count'], obj.plan['maximum_trial_count']), (68, 80))
        self.assertEqual(obj.plan['config']['total_honest_input_tps'], rates)
        for cell in obj.resolved:
            self.assertEqual(cell['effective']['useful_transaction_bytes'], 700)
            self.assertEqual(sum(cell['allocation']['counts']), 20 * cell['effective']['total_honest_input_tps'])
        equivalent = self.root / 'equivalent.json'
        equivalent.write_text(json.dumps(selected))
        self.assertEqual(remote.Bench(self.settings, equivalent).plan, obj.plan)
        selected['bench']['tx_size'] += 1
        self.assertNotEqual(remote.Bench(self.settings, selected).plan['plan_sha256'], obj.plan['plan_sha256'])
        self.assertEqual(self.original, self.params.read_bytes())
        self.assertEqual(self.selected(), json.loads(self.original))

    def test_single_rate_and_refinement_modes(self):
        self.assertNotIn('refinement', self.selected(rate='25')['bench'])
        self.assertNotIn('refinement', self.selected(rate='25,50', refine_points='0')['bench'])
        refinement = self.selected(rate='25,50', refine_points='2')['bench']['refinement']
        self.assertEqual(refinement, dict(max_points=2, min_step_tps=50, min_slope_drop=0.1))
        self.assertEqual(config.parameters(self.selected(rate='80001,500000'))['total_honest_input_tps'],
                         [80_001, 500_000])
        for bad in [dict(rate='10', refine_points='1'), dict(refine_points='17'),
                    dict(tx_size='0'), dict(tx_size='4097'), dict(rate='10, 9'),
                    dict(rate='10,10'), dict(rate='500001'), dict(protocols='raptr,'),
                    dict(protocols='typo'), dict(rate=''), dict(rate='1e3'), dict(nodes='7,07')]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                config.parameters(self.selected(**bad))

    def test_missing_testbed_and_incompatible_protocol_cannot_launch(self):
        with patch.object(remote.InstanceManager, 'create', side_effect=AssertionError('no acquire')):
            for n in ('13', '20'):
                with self.subTest(n=n), self.assertRaises(ValueError):
                    remote.Bench(self.settings, self.selected(protocols='delugi', nodes=n)).remote()
        obj = remote.Bench(self.settings, self.selected(nodes='20', protocols='simpleit-mempool,autobahn'))
        for cell in obj.resolved:
            self.assertTrue(cell['effective']['threshold_signatures'])
            self.assertFalse(cell['effective']['use_fast_path'])
        defaults = config.example_parameters(20)
        self.assertNotIn('delugi', config.parameters(defaults)['protocols'])

    def test_unsafe_empty_or_ambiguous_fleet_selector_fails_closed(self):
        self.assertIsNone(config.selected_nodes(None))
        self.assertEqual(config.selected_nodes('7, 10'), [7, 10])
        for value in ('', ' ', '7,,10', '7,7', '07', '-1', '4.0', '3', '51', 'all', '7/..'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                config.selected_nodes(value)

    def test_bad_log_sample_rejected_before_artifact_or_cloud_access(self):
        obj = remote.Bench(self.settings, self.selected(protocols='raptr', nodes='7,10'))
        with patch.object(obj, 'validate') as validate:
            for count in ('-1', True, 8, '01', 'NaN', 3.0, ''):
                with self.subTest(count=count), self.assertRaisesRegex(ValueError, 'log-sample-hosts'):
                    obj.remote(log_sample_hosts=count)
            validate.assert_not_called()

    @unittest.skipUnless(importlib.util.find_spec('fabric'), 'install benchmark/requirements.txt')
    def test_real_fab_parser_workload_and_settings_agree(self):
        args = [sys.executable, '-B', '-m', 'fabric', 'plan', '--params', str(self.params),
                '--protocols', 'delugi,raptr', '--nodes', '7,10', '--tx-size', '1024',
                '--rate', '50,100,200,400,800,1600,3200', '--refine-points', '0']
        plans = []
        for i, flags in enumerate((['--workload-only'], ['--settings', str(self.settings)])):
            output = self.root / f'plan-{i}.json'
            result = subprocess.run(args + flags + ['--output', str(output)], cwd=ROOT / 'benchmark',
                                    capture_output=True, text=True, timeout=45, check=True)
            summary = json.loads(result.stdout)
            self.assertTrue(summary['no_cloud_calls'])
            self.assertEqual(summary['tx_size'], 1024)
            self.assertEqual((summary['trials'], summary['maximum_trials']), (28, 28))
            plans.append(config.read(output)['plan'])
        self.assertEqual(*plans)
        self.assertFalse((self.root / '.state').exists())

    @unittest.skipUnless(importlib.util.find_spec('fabric'), 'install benchmark/requirements.txt')
    def test_remote_local_and_lifecycle_forward_selection(self):
        import fabfile
        args = dict(protocols='autobahn', nodes='7', rate='123', tx_size='321')
        selected = self.selected(**args)
        with patch.object(fabfile, 'show'), patch.object(fabfile, 'Bench') as bench:
            bench.return_value.remote.return_value = dict(status='completed')
            fabfile.remote.body(None, settings=self.settings, params=self.params, log_sample_hosts='1', **args)
            bench.return_value.remote.assert_called_once_with(None, log_sample_hosts='1')
            for task in (fabfile.remote, fabfile.create, fabfile.install):
                task.body(None, settings=self.settings, params=self.params, **args)
                bench.assert_called_with(self.settings, selected)
            with patch('run_sweep.local', return_value=dict(status='completed')) as execute:
                fabfile.local.body(None, 'manifest', 'output', params=self.params, unshaped_loopback=True, **args)
                self.assertEqual(execute.call_args.args[0], remote.Bench(self.settings, selected).plan)
            with patch.object(fabfile, 'manage') as manage:
                for task in (fabfile.info, fabfile.start, fabfile.stop, fabfile.destroy):
                    task.body(None, settings=self.settings, nodes='7,10')
                    manage.assert_called_with(self.settings, task.name, [7, 10])
                with self.assertRaises(ValueError):
                    fabfile.destroy.body(None, settings=self.settings, nodes='')
                self.assertEqual(manage.call_count, 4)

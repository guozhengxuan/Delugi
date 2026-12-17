"""Check the uniform local sweep contract without launching validators."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import run_sweep
import run_counterpart_local
import campaign_adapters
import uniform_replay


class UniformSweep(unittest.TestCase):
    def setUp(self):
        self.params = json.loads((ROOT/'benchmark/configs/sweep.parameters.json').read_bytes())
        self.params['bench'].update(nodes=[4], duration=30, drain=15, runs=1, rate=[20, 70, 120],
                                    cases=['healthy', 'silent-first-leader'], faults=1, fault_rate=100)
        self.params['bench'].pop('refinement', None)
        node = self.params['node']
        node.update(delay_ms=10, Delta_ms=100, egress_mbps=20)
        for p in ('autobahn', 'autobahn-blips'):
            node['protocol_options'][p]['threshold_signatures'] = True
        self.config = run_sweep.parameters(self.params)

    def test_network_and_timer_arguments_reach_every_runner(self):
        self.assertEqual(len(self.config['protocols']), 8)
        for p in self.config['protocols']:
            for case in ('healthy', 'silent-first-leader'):
                with self.subTest(protocol=p, case=case):
                    resolved = campaign_adapters.resolve(self.config, p, 4, 100, case, local_ports=True)
                    roles = ({'binary': 'node', 'build_receipt': 'receipt'} if p in ('delugi', 'raptr')
                             else {'source_build_receipt': 'receipt'})
                    cmd = campaign_adapters.local_command(resolved, roles, '/tmp/trial',
                                                          seconds=30, drain=15, uniform=True)
                    def arg(key):
                        return cmd[cmd.index(key)+1]
                    self.assertEqual(arg('--rate'), '100')
                    self.assertEqual(arg('--delta-ms' if '--delta-ms' in cmd else '--bound-ms'), '100')
                    ab = p.startswith('autobahn')
                    self.assertEqual(arg('--replay-uniform-delay-ms' if ab else '--uniform-delay-ms'), '10')
                    self.assertEqual(arg('--replay-egress-mbps' if ab else '--uniform-egress-mbps'), '20')
                    self.assertEqual('--threshold-signatures' in cmd, ab)
                    if ab:
                        self.assertEqual(arg('--local-replay'), 'uniform')
                        self.assertEqual(arg('--fast-path-timeout-ms'), '25')
                        self.assertEqual(arg('--view-timeout-ms'), '100')
                        self.assertEqual('--replay-stress-silent-proxy' in cmd, case != 'healthy')
                    if p == 'delugi':
                        self.assertTrue(cmd[1].endswith('run_uniform_delugi.py'))
                    if p.startswith('simpleit'):
                        self.assertEqual(arg('--round-timeout-multiplier'), '8')
                    if p == 'commit-moonshot':
                        self.assertEqual(arg('--view-timeout-multiplier'), '3')
                    if p == 'mysticeti-c':
                        self.assertEqual('--silent-first-leader' in cmd, case != 'healthy')
                    with self.assertRaisesRegex(ValueError, 'four validators'):
                        campaign_adapters.local_command(resolved, roles, '/tmp/trial', nodes=10, uniform=True)

    def test_uniform_requires_actual_matrix_and_sender_cap(self):
        controls = run_counterpart_local.local_network(self.config, True)
        self.assertEqual(controls['topology'], 'uniform-loopback')
        self.assertEqual(run_counterpart_local.local_network(self.config, False)['added_one_way_delay_ms'], 0)
        resolved = {'nodes':4, 'effective':{'faulty_identities':[1], 'network':controls}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'proxy.json'
            for delay, rate in [(0,20), (10,100)]:
                path.write_text(json.dumps({'delay_matrix_ms':uniform_replay.matrix(4,delay),
                                            'source_egress_mbps':rate}))
                with self.assertRaisesRegex(ValueError, 'settings differ'):
                    run_sweep.proxy_evidence(path, resolved)
            report = {'delay_matrix_ms':uniform_replay.matrix(4,10), 'source_egress_mbps':20}
            path.write_text(json.dumps(report))
            with patch.object(uniform_replay, 'validate', return_value={'active_directed_paths':6}) as check:
                bound = run_sweep.proxy_evidence(path, resolved)
            check.assert_called_once_with(report, [0,2,3])
            self.assertEqual(bound['active_directed_paths'], 6)
            self.assertEqual(len(bound['report_sha256']), 64)

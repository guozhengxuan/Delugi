import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import run_counterpart_local as local
import run_counterpart_matrix as matrix


class Matrix(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.receipt = self.base / 'build-receipt.json'
        self.receipt.write_text('{}')
        self.config = json.loads((ROOT / 'benchmarks/configs/counterparts-local.example.json').read_bytes())

    def test_common_profiles_select_the_shared_executable_from_one_receipt(self):
        self.config['protocols'] += ['delugi', 'raptr']
        self.config['protocol_options'].update(delugi={}, raptr={})
        binary = self.base / 'raptr-shared-node'
        with patch.object(matrix, 'resolve_receipt', return_value=self.receipt), \
                patch.object(local, 'verify_receipt', return_value=({'node': binary}, {})) as verify:
            cells = matrix.plan(self.config, self.receipt, self.base, ['healthy'], [])
        common = {row['protocol']: row['command'] for _, row in cells if row['protocol'] in ('delugi', 'raptr')}
        self.assertEqual(set(common), {'delugi', 'raptr'})
        self.assertEqual(verify.call_count, 2)
        for command in common.values():
            self.assertEqual(command[command.index('--binary') + 1], str(binary))
            self.assertIn(str(self.receipt), command)

    def test_plan_binds_each_cell_to_requested_profile_rate_and_case(self):
        self.config['total_honest_input_tps'] = [100, 150]
        with patch.object(matrix, 'resolve_receipt', return_value=self.receipt) as receipt:
            cells = matrix.plan(self.config, self.receipt, self.base, ['healthy'],
                                [('autobahn-blips', 'pause-first-leader')])
        self.assertEqual(receipt.call_count, len(self.config['protocols']))
        self.assertEqual(len(cells), 2 * (len(self.config['protocols']) + 1))
        names = set()
        for name, cell in cells:
            self.assertNotIn(name, names)
            names.add(name)
            self.assertIn(str(self.receipt), cell['command'])
            self.assertIn(str(self.base / name / 'trial'), cell['command'])
            self.assertEqual(cell['requested']['useful_transaction_bytes'], 512)
            self.assertEqual(cell['effective']['network']['added_one_way_delay_ms'], 0)
            self.assertIsNone(cell['effective']['network']['validator_egress_mbps'])
            self.assertEqual('--pause-replica' in cell['command'], cell['case'] == 'pause-first-leader')

    def test_bad_late_case_creates_no_output(self):
        cfg = self.base / 'config.json'
        cfg.write_text(json.dumps(self.config))
        with patch.object(matrix, 'resolve_receipt', return_value=self.receipt), self.assertRaises(ValueError):
            matrix.run(cfg, self.receipt, self.base/'new', ['healthy'], [('simpleit-mempool', 'pause-first-leader')])
        self.assertFalse((self.base / 'new').exists())

    def test_unshaped_exec_does_not_inherit_delay_helper(self):
        out = self.base / 'cell'
        command = [sys.executable, '-c', "import os; assert 'DELUGI_NETWORK_DELAY_MS' not in os.environ"]
        with patch.dict(os.environ, {'DELUGI_NETWORK_DELAY_MS': '15'}):
            local.execute({'command': command}, out)
        self.assertTrue((out / 'controller.log').is_file())

    def test_failure_index_preserves_remaining_cells(self):
        cfg = self.base / 'config.json'
        cfg.write_text(json.dumps(self.config))
        with patch.object(matrix, 'resolve_receipt', return_value=self.receipt), patch.object(matrix, 'execute',
                          side_effect=subprocess.CalledProcessError(1, ['validator'])), self.assertRaises(subprocess.CalledProcessError):
            matrix.run(cfg, self.receipt, self.base/'new', ['healthy'], [])
        index = json.loads((self.base / 'new/index.json').read_bytes())
        self.assertEqual(list(index['trials'].values()), ['interrupted-or-failed'] + ['pending']*(len(self.config['protocols'])-1))

    def test_verified_offline_reduction_preserves_failure_and_pending_cell(self):
        states = {'done': 'finished', 'moon': 'interrupted-or-failed', 'next': 'pending'}
        record = {'schema': 1, 'config_sha256': 'a', 'manifest_sha256': 'b',
                  'network': 'unshaped loopback', 'trials': states}
        raw_index = json.dumps(record).encode()
        (self.base/'index.json').write_bytes(raw_index)
        cells = [(name, {'protocol': 'commit-moonshot'}) for name in states]
        for name, config in cells[:2]:
            trial = self.base/name/'trial'
            trial.mkdir(parents=True)
            (trial.parent/'resolved.json').write_text(json.dumps(config))
            (trial/'manifest.json').write_text(json.dumps({'status':'verified'}))
        trial = self.base/'moon/trial'
        history = trial/'manifest.failed-before-offline-reduction.json'
        history.write_text(json.dumps({'status':'failed','run_id':'one'}))
        for filename in ('public-archive-index.json','public-config.json'):
            (trial/filename).write_text('{}')
        original = matrix.digest(history)
        result = {'status':'verified', 'run_id':'one', 'offline_reduction':{'original_manifest_sha256': original},
                  'archive_sha256':matrix.digest(trial/'public-archive-index.json'),
                  'configuration_sha256':matrix.digest(trial/'public-config.json')}
        (trial/'manifest.json').write_text(json.dumps(result))
        resumed = matrix.resume_after_reduction(record, cells, self.base)
        self.assertEqual(list(resumed['trials'].values()), ['finished','finished','pending'])
        self.assertEqual((self.base/'index.before-continuation.json').read_bytes(),raw_index)
        history.write_text(json.dumps({'status':'failed','run_id':'other'}))
        with self.assertRaisesRegex(ValueError,'original run'):
            matrix.resume_after_reduction(record,cells,self.base)


if __name__ == '__main__':
    unittest.main()

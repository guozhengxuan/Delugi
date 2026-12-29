"""Check the final consumer boundary without building or starting validators."""
from contextlib import closing, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import experiment_retention
import qualify_counterparts as gate
import qualify_raptr_stall as stall
import run_counterpart_local as local
import run_counterpart_matrix as matrix
import trial_storage


class LocalRetention(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.cell = self.base/'cell'
        self.receipt = self.base/'unified-build.json'
        self.receipt.write_text('{}')

    def make_trial(self, resolved, cell):
        trial = cell/'trial'
        trial.mkdir(parents=True)
        cohort = dict(scheduled=1, admitted=1, completed=1, window=dict(completion_count=1),
                      origins=[dict(origin=0, scheduled=1, window_completion_count=1)])
        (trial/'manifest.json').write_text(json.dumps(dict(status='completed', cohort=cohort)))
        with closing(sqlite3.connect(trial/'cohort.sqlite')) as db:
            db.executescript("""
                CREATE TABLE windows(replica, start, end, correct);
                CREATE TABLE requests(origin, admitted, done);
                INSERT INTO windows VALUES(0, 0, 10000, 1);
                INSERT INTO requests VALUES(0, 1000, 7000);
            """)

    def test_standalone_reduces_output_gaps_before_retiring_database(self):
        with patch.object(local, 'prepare', return_value={}), patch.object(local, 'execute', self.make_trial):
            local.run({}, 'raptr', 'healthy', 4, 100, self.receipt, self.cell)
        report = self.cell/'result.json'
        result = trial_storage.read(report, hashlib.sha256(report.read_bytes()).hexdigest())
        self.assertEqual(result['output_gaps'][0]['max_gap_ms'], 7)
        self.assertFalse((self.cell/'trial/cohort.sqlite').exists())
        self.assertTrue((self.cell/'trial/manifest.json').is_file())
        self.assertTrue(self.receipt.is_file())

    def test_missing_aggregate_or_failed_write_cannot_trigger_cleanup(self):
        self.make_trial({}, self.cell)
        with patch.object(experiment_retention, 'finish') as finish:
            with patch.object(trial_storage, 'write_result', side_effect=OSError('disk full')):
                with self.assertRaisesRegex(OSError, 'disk full'):
                    local.retain_verified('raptr', self.cell)
            (self.cell/'trial/manifest.json').write_text('{"status":"completed"}')
            with self.assertRaisesRegex(ValueError, 'cohort'):
                local.retain_verified('raptr', self.cell)
            finish.assert_not_called()
        self.assertTrue((self.cell/'trial/cohort.sqlite').is_file())

    def test_resumed_cell_cannot_publish_into_a_linked_directory(self):
        other = self.base/'other'
        self.make_trial({}, other)
        self.cell.symlink_to(other, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'unlinked'):
            local.retain_verified('raptr', self.cell)
        self.assertFalse((other/'result.json').exists())
        self.assertTrue((other/'trial/cohort.sqlite').is_file())

    def test_legacy_matrix_cleans_each_finished_cell_before_the_next(self):
        cells = [('a', dict(protocol='raptr')), ('b', dict(protocol='raptr'))]

        def execute(resolved, cell):
            if cell.name == 'b':
                self.assertFalse((self.cell/'a/trial/cohort.sqlite').exists())
                self.assertTrue((self.cell/'a/result.json').is_file())
            self.make_trial(resolved, cell)

        with patch.object(matrix, 'plan', return_value=cells), patch.object(matrix, 'execute', execute):
            matrix.run(self.receipt, self.receipt, self.cell, ['healthy'], [])
        self.assertFalse((self.cell/'b/trial/cohort.sqlite').exists())
        self.assertEqual(json.loads((self.cell/'index.json').read_bytes())['trials'],
                         {'a': 'finished', 'b': 'finished'})

    def test_qualification_retains_verified_rejection_but_defers_failed_cell(self):
        protocol = 'commit-moonshot'

        def plan_for(profile, rate, paper):
            return dict(config=dict(duration=dict(measure_s=30, warmup_s=15), protocol_options={profile: {}}),
                        trials=[dict(id='x', protocol=profile, nodes=4, case='healthy',
                                     total_honest_input_tps=rate, repeat=1)])

        def run_cell(plan, row, receipt, base):
            base.mkdir()
            if row['rate'] == 10000:
                raise ValueError('incomplete replay')
            return dict(status='completed', warmup_us=15_000_000, controls=dict(max_block_bytes=1048576),
                        cohort=dict(scheduled=750000, admitted=0, completed=0, measurement_us=30_000_000,
                                    warmup=dict(scheduled=375000, duration_us=15_000_000),
                                    window=dict(completion_count=0)))

        command = ['gate', '--manifest', str(self.receipt), '--output', str(self.cell), '--protocols', protocol]
        with patch.object(sys, 'argv', command), patch.object(gate, 'plan_for', plan_for), \
                patch.object(gate, 'run_cell', run_cell), patch.object(experiment_retention, 'finish') as finish, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(gate.main(), 1)
        verified = self.cell/'commit-moonshot-25000'
        report = verified/'qualification.json'
        finish.assert_called_once_with(verified, report=report, sha256=hashlib.sha256(report.read_bytes()).hexdigest())
        failed, rejected = json.loads((self.cell/'gate.json').read_bytes())
        self.assertEqual(failed['status'], 'failed')
        self.assertEqual(json.loads(report.read_bytes()), rejected)
        self.assertFalse(rejected['accepted'])
        self.assertEqual(rejected['metrics']['unadmitted'], 750000)

    def test_raptr_interrupted_verification_leaves_failure_record(self):
        stamp = dict(format='delugi-unified-build-v1', profile='release')
        with patch.object(stall.native, 'archive_build', return_value=(stamp, {})), \
                patch.object(stall, 'config', return_value={}), patch.object(stall, 'supervise'), \
                patch.object(stall.sustained, 'bound_files', return_value={}), \
                patch.object(stall.native, 'verify_archive', side_effect=ValueError('bad evidence')), \
                patch.object(experiment_retention, 'finish') as finish:
            with self.assertRaisesRegex(ValueError, 'bad evidence'):
                stall.execute(self.base/'binary', self.receipt, self.cell, 10000, False)
            finish.assert_not_called()
        self.assertEqual(json.loads((self.cell/'qualification.json').read_bytes())['status'], 'failed')


if __name__ == '__main__':
    unittest.main()

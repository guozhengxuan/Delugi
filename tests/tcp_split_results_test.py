"""Offline reporting for scheduled TCP window comparisons at identical loads."""
import csv
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'benchmark'))
from bench import decomposition, role_plot
import campaign_plot
import sweep_results as sweep


def trial(retain, status='completed', sample_ms=100):
    row = dict(trial_id=f'moonshot-{retain}', protocol='commit-moonshot', nodes=31,
               case='healthy', repeat=1, rate=50000, phase='coarse', duration_s=30,
               tcp_window=dict(retain_after_idle=retain, sample_ms=sample_ms), status=status)
    if status == 'completed':
        row['metrics'] = dict(goodput_tps=41000 if retain else 31000,
                              p50_ms=200 if retain else 800, tcp_retain_after_idle=retain,
                              tcp_sample_ms=sample_ms)
    return row


class SplitResults(unittest.TestCase):
    def test_export_respects_treatment_and_repeat_boundaries(self):
        rows = [trial(True), trial(False), dict(trial(True), repeat=2, trial_id='again')]
        rows[-1]['metrics']['goodput_tps'] = 43000
        with tempfile.TemporaryDirectory() as tmp:
            out = sweep.export_reports({'rows': rows}, tmp)
            self.assertEqual(out['groups'], 2)
            report = json.loads(Path(out['summary']).read_text())
            decay, retain = report['by_rate']
            self.assertEqual([sweep.tcp_label(r) for r in (decay, retain)], ['TCP decay', 'TCP retain'])
            self.assertEqual((decay['goodput_tps'], retain['goodput_tps']), (31000, 42000))
            self.assertEqual((decay['admission_p50_ms'], retain['admission_p50_ms']), (800, 200))
            self.assertEqual((decay['trials'], retain['trials']), (1, 2))
            with Path(out['by_rate_csv']).open() as stream:
                self.assertEqual([json.loads(r['tcp_window']) for r in csv.DictReader(stream)],
                                 [decay['tcp_window'], retain['tcp_window']])
            self.assertEqual(sweep.grouped(sweep.trial_rows(report)), report['by_rate'])

    def test_unmeasured_treatment_survives_plan_replay(self):
        for status in ('not_run', 'failed'):
            missing = trial(True, status)
            cell = dict(id=missing['trial_id'], tcp_window=missing.pop('tcp_window'))
            state = dict(rows=[missing, trial(False)])
            plan = dict(trials=[cell])
            decay, retain = sweep.grouped(sweep.trial_rows(state, plan))
            self.assertEqual(retain['tcp_window'], cell['tcp_window'])
            self.assertEqual((decay['measured_trials'], retain['measured_trials']), (1, 0))
            self.assertIsNone(retain['goodput_tps'])
            missing['tcp_window'] = decay['tcp_window']
            with self.assertRaisesRegex(ValueError, 'differs from plan'):
                sweep.trial_rows(state, plan)

    def test_sampling_interval_and_effective_settings(self):
        rows = sweep.trial_rows(dict(rows=[trial(False), trial(False, sample_ms=250)]))
        self.assertEqual(len(sweep.grouped(rows)), 2)
        for field, value in (('tcp_sample_ms', 200), ('tcp_retain_after_idle', True)):
            with self.assertRaisesRegex(ValueError, 'TCP settings'):
                sweep.grouped([dict(rows[0], **{field: value})])

    def test_historical_campaign_with_global_telemetry_keeps_one_series(self):
        rows = [trial(False), trial(False, 'failed')]
        for row in rows:
            del row['tcp_window']
        group, = sweep.grouped(sweep.trial_rows(dict(rows=rows)))
        self.assertNotIn('tcp_window', group)
        self.assertEqual(sweep.tcp_label(group), '')
        self.assertEqual((group['trials'], group['failed_trials']), (2, 1))

    def test_decomposition_and_role_tables_identify_each_treatment(self):
        parser = SimpleNamespace(rows=[trial(False), trial(True)], stages={})
        rows = list(decomposition._records(parser))
        self.assertEqual([r['tcp_treatment'] for r in rows], ['TCP decay', 'TCP retain'])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'roles.csv'
            role_plot.table(rows, path)
            with path.open() as stream:
                self.assertEqual({(r['tcp_treatment'], r['tcp_configured_sample_ms'])
                                  for r in csv.DictReader(stream)}, {('TCP decay', '100'), ('TCP retain', '100')})

    @unittest.skipUnless(importlib.util.find_spec('matplotlib'), 'matplotlib required for figure export')
    def test_single_rate_and_achieved_throughput_figures_keep_both_treatments(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows = [trial(True), trial(False)]
            out = campaign_plot.render({'synthetic': True, 'rows': rows}, tmp, formats=['svg'])
            self.assertEqual(out['rate_points'], 1)
            for path in out['files']:
                figure = Path(path).read_text()
                self.assertIn('TCP retain', figure)
                self.assertIn('TCP decay', figure)


if __name__ == '__main__':
    unittest.main()

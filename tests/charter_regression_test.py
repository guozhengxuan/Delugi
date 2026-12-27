"""Checks for Dec 28 disclosure, prefix and receipt boundaries."""
from pathlib import Path
from tempfile import TemporaryDirectory
import csv
import importlib.util
import tomllib
import unittest

import build_unified_native as build
import campaign_execute as controller
import campaign_plot
import sweep_results as results

ROOT = Path(__file__).resolve().parents[1]


class Review(unittest.TestCase):
    def test_overlapping_decisions(self):
        spec = importlib.util.spec_from_file_location('autobahn_verify', ROOT/'core/autobahn/src/verify_output.py')
        verified = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verified)
        agreed = {}
        for i, count in enumerate([1, 4, 2, 3]):
            slots = {s:(i, f'{s:064x}') for s in range(1, count+1)}
            self.assertEqual(len(verified.merge_decisions(agreed, slots, i, count)), count)
        # A disagreement at slot three is beyond the common prefix of one.
        slots[3] = (3, 'f'*64)
        with self.assertRaisesRegex(ValueError, 'slot 3'):
            verified.merge_decisions(agreed, slots, 3, 3)
        del slots[2]
        with self.assertRaises(ValueError):
            verified.merge_decisions(agreed, slots, 3, 2)
        with self.assertRaises(ValueError):
            verified.merge_decisions(agreed, {}, 3, 0)

    def test_profile_labels(self):
        selections = [
            ('simpleit-dispersed', {}), ('simpleit-mempool', {}),
            ('simpleit-mempool', dict(threshold_signatures=True, author_collected=True)),
            ('simpleit-mempool', dict(threshold_signatures=True)),
            ('commit-moonshot', {}), ('commit-moonshot', dict(dissemination='shared')),
            ('commit-moonshot', dict(dissemination='simpleit')),
            ('autobahn', dict(threshold_signatures=True,use_fast_path=False)),
            ('autobahn', dict(threshold_signatures=True,use_fast_path=True)),
            ('autobahn', dict(threshold_signatures=False,use_fast_path=True)),
            ('autobahn-blips', dict(threshold_signatures=True,use_fast_path=True))]
        rows = []
        for i,(protocol, options) in enumerate(selections):
            cfg = dict(duration={'measure_s':30},protocol_options={protocol:options})
            cell = dict(id=str(i),case='healthy',nodes=4,protocol=protocol,repeat=0,total_honest_input_tps=10000)
            rows.append(dict(controller.trial_row(cell, dict(config=cfg)), status='not_run'))
        with TemporaryDirectory() as temp:
            path = Path(temp)/'results.csv'
            controller.table(rows, path)
            with path.open() as fh:
                exported = list(csv.DictReader(fh))
        self.assertEqual(len(set(r['profile_id'] for r in exported)), len(rows))
        labels = {r['profile_label'] for r in exported}
        self.assertIn('Commit Moonshot + Simple-IT threshold lanes (hybrid)', labels)
        self.assertIn('Simple-IT Mempool + author-collected lane BLS', labels)
        self.assertIn('Autobahn (threshold-bls-v2, fast-path off)', labels)
        curves = {results.series_key(g) for g in results.grouped(rows)}
        self.assertEqual(len(curves), len(rows))
        self.assertEqual({campaign_plot._profile(k)[0] for k in curves}, labels)

    def test_offline_subset_is_a_lock_projection(self):
        full = (ROOT/build.LOCK).read_text()
        projected = build.project_lock(full)
        def pins(text):
            return {(pkg['name'],pkg['version'],pkg.get('source'),pkg.get('checksum'))
                    for pkg in tomllib.loads(text)['package']}
        self.assertLess(pins(projected), pins(full))
        self.assertFalse(any(x[0].startswith('simpleit-dispersed') for x in pins(projected)))
        self.assertEqual(projected, build.project_lock(projected))

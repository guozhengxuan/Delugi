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
    def test_autobahn_drain_cannot_admit_late_arrivals(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from baselines import autobahn_cohort as ingress

        # Execute the ingress callback before observing the frozen ledger.
        # The socket setup crosses the load cutoff, no real I/O is used.
        for global_rate in (None, 8):
            for stamp, expected in ((999999, 2), (1000000, 0), (1000001, 0)):
                root = Path(self.enterContext(TemporaryDirectory()))
                args = SimpleNamespace(rate=2, origin=0, epoch_ns=0, duration_us=500000,
                    warmup_us=500000, drain_us=5000000, workers=1, global_rate=global_rate,
                    honest_origins='0,1,2,3', planned_counts='2,2,2,2', useful_bytes=25,
                    observer_dir=root, output=root/'ledger.json', address='127.0.0.1:1')
                ns = [0]
                def execute(*, target, daemon):
                    def run():
                        target()
                        ns[0] = 6000000000
                    return SimpleNamespace(start=run)
                stream = Mock()
                stream.setsockopt.side_effect = lambda *_: ns.__setitem__(0, stamp*1000)
                with patch.object(ingress.threading, 'Thread', execute), \
                     patch.object(ingress.socket, 'create_connection', return_value=stream), \
                     patch.object(ingress.time, 'clock_gettime_ns', lambda *_: ns[0]), \
                     patch.object(ingress, 'write_ledger'):
                    ledger = ingress.collect(args)
                self.assertEqual(stream.sendall.call_count, expected)
                self.assertEqual(len(ledger['requests']), 2)
                self.assertEqual(sum(r['admitted_us'] is not None for r in ledger['requests']), expected)
                self.assertEqual(ledger['native_enqueued_count'], expected)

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

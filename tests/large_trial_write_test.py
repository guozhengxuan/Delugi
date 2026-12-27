"""Explicit 290 + 30 MiB controller stress. No deployment, credentials or network."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1]/'scripts')]
import campaign_execute as engine
import common_sustained_remote_test as common
import remote_native_test as native
import trial_storage as storage


@unittest.skipUnless(os.environ.get('DELUGI_LARGE_TRIAL_TEST') == '1',
                     'set DELUGI_LARGE_TRIAL_TEST=1 for the full 320 MiB replay')
class LargeTrialWrite(unittest.TestCase):
    def _check(self, writer):
        # Each 1 MiB string is shared in memory on input but appears in full on
        # disk. A distinct sequence marker keeps the 32 MiB chunks different.
        mib = 1024**2
        blocks = ['x'*mib]
        reports = [dict(origin=i, prefix=[hashlib.sha256(f'{i}/{j}'.encode()).hexdigest()
                                             for j in range(2200)]) for i in range(2)]
        trace = dict(hosts=list(range(31)), diagnostic=blocks * 30)
        payload = dict(replica_evidence=reports,
                       diagnostics=[[i, *blocks] for i in range(290)])
        observed = []
        original_write = storage.write
        def record(path, data):
            observed.append(path.name)
            original_write(path, data)
        original_json = engine.prep.json_file
        def no_prewrite(path, data, *args, **kwargs):
            if Path(path).name == 'result.json' and 'replica' not in data:
                self.fail('controller pre-wrote an unbounded result')
            return original_json(path, data, *args, **kwargs)

        def replay(path):
            self.assertEqual(observed, ['tcp-window.json', 'result.json'])
            self.assertLess(path.stat().st_size, 4096)
            self.assertGreaterEqual(path.with_name('tcp-window.json').stat().st_size, 30*mib)
            root = json.loads(path.read_bytes())
            self.assertGreaterEqual(root['bytes'], 290*mib)
            self.assertEqual(len(root[storage.PARTS]), 10)
            self.assertEqual(len(set(root[storage.PARTS])), 10)
            first = path.with_name('trial-' + root[storage.PARTS][0] + '.part')
            self.assertNotIn(b'"replica_prefix_v1"', first.read_bytes())
            digest = engine.prep.sha(path)
            saved = engine.read_trial_result(path, digest)
            self.assertEqual(saved['tcp_window'], trace)
            self.assertEqual(saved['diagnostics'], payload['diagnostics'])
            self.assertEqual(saved['replica_evidence'], reports)
            del saved
            with first.open('r+b') as stream:
                stream.write(b'?')
            with self.assertRaisesRegex(ValueError, 'saved trial result changed'):
                engine.read_trial_result(path, digest)

        with patch.object(storage, 'write', side_effect=record), patch.object(engine.prep, 'json_file', no_prewrite):
            writer(payload, trace, replay)

    def test_campaign(self):
        def run(payload, trace, replay):
            with tempfile.TemporaryDirectory() as tmp:
                policy = dict(retain_after_idle=True, sample_ms=100)
                resolved = dict(protocol='raptr', nodes=31, effective=dict(tcp_window=policy),
                                requested=dict(tcp_window=policy))
                with patch.object(engine, '_run_published', return_value=dict(payload, status='completed')), \
                     patch('tcp_window.observe', side_effect=lambda _p, _h, execute: (execute(), trace)):
                    engine.run_published(resolved, dict(hosts=list(range(31))), tmp, {})
                replay(Path(tmp)/'result.json')
        self._check(run)

    def _standalone(self, invoke):
        # Exercise the actual adapter lifecycle against fixture hosts. Inject
        # controller-only diagnostics at the adapter's hand-off to storage.
        def run(payload, trace, replay):
            calls = []
            original = storage.write_result
            def save(path, outcome):
                calls.append(path)
                original(path, dict(outcome, **payload, tcp_window=trace))
                # The standalone fixture cleans up when its driver returns.
                replay(path)
            with patch.object(storage, 'write_result', side_effect=save):
                outcome = invoke()
            self.assertEqual(outcome['status'], 'completed', outcome.get('error'))
            self.assertEqual(len(calls), 1)
        self._check(run)

    def test_native_standalone(self):
        case = native.NativePlacement()
        case.setUp()
        self.addCleanup(case.tearDown)
        self._standalone(lambda: case.fake_lifecycle()[0])

    def test_common_standalone(self):
        case = common.CommonLifecycle()
        self._standalone(lambda: case.run_fixture()[0])


if __name__ == '__main__':
    unittest.main()

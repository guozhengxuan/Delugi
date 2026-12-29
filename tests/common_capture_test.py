"""No provider access. Set DELUGI_CAPTURE_RECEIPT to exercise a real local release."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
import common_capture
import native_capture
import run_sustained as runner
from run_network import verify_shared_delugi_build


class Loopback:
    defer_verification = shared_storage = True

    def __init__(self, binary):
        self.nonce, self.binary = uuid.uuid4().hex, binary

    def prepare(self, config, directory):
        self.directory = directory
        return config

    def child(self, i, d):
        return runner.Child(self.binary, d/'config.json', i, d)

    def configure_network(self):
        return {}

    provenance = clear_network = close = configure_network

    def evidence_shards(self, origins, snapshots, frozen_at):
        def one(i):
            path = self.directory/f'remote-config-{i}.json'
            shutil.copyfile(self.directory/'config.json', path)
            guest = self.directory/f'guest-{i}'
            guest.mkdir()
            shutil.copyfile(path, guest/'config.json')
            return json.loads(subprocess.check_output([sys.executable, '-B', str(ROOT/'scripts/delugi_origin.py'),
                str(guest/'config.json'), 'collect', str(i)], input=json.dumps(
                    dict(snapshot=snapshots[i], frozen_at=frozen_at[i])).encode()))

        with ThreadPoolExecutor(max_workers=4) as pool:
            return dict(zip(origins, pool.map(one, origins)))

    def download_shards(self, ids, out):
        class Connection:
            def command(self, cmd, *, input, stdout, **kwargs):
                common_capture.send(json.loads(input), stdout)

        result = {}
        for i in ids:
            guest = self.directory/f'guest-{i}'
            src = Path('/tmp/delugi-evaluation-'+self.nonce)
            src.mkdir(mode=0o700)
            try:
                shutil.copytree(guest, src, dirs_exist_ok=True)
                result[i] = native_capture.download(out, i, Connection(), [],
                    common_capture._metadata('delugi', self.nonce, i), 30)
            finally:
                shutil.rmtree(src)
            shutil.rmtree(guest)
        return result


class Capture(unittest.TestCase):
    def test_prefix_conflict_rejected_in_replay(self):
        from observer_receipts_test import Controller, receipts
        c = Controller()
        c.bad_prefix = True
        with tempfile.TemporaryDirectory() as tmp:
            record, index = receipts.collect(c, c.snapshots, Path(tmp)/'receipts', list(range(4)),
                dict.fromkeys(range(4), 10), 'compact', defer_prefix=True)
            self.assertNotIn('agreement', record)
            with self.assertRaises(AssertionError):
                receipts.prefix_agreement(common_capture._Prefixes(record['prefix_replies']), index, list(range(4)))

    @unittest.skipUnless(os.environ.get('DELUGI_CAPTURE_RECEIPT'), 'requires matched local common release')
    def test_signed_four_replica_replay_after_worker_removal(self):
        receipt = Path(os.environ['DELUGI_CAPTURE_RECEIPT'])
        binary = receipt.parent/'raptr-shared-node'
        verify_shared_delugi_build(binary, receipt, runner.STORAGE_PROFILES[1])
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp).resolve()
            d = Loopback(binary)
            r = runner.run_trial(binary, out/'trial', 100, 1, 2, useful_bytes=25, bound_ms=100, drain_seconds=5,
                global_arrivals=True, storage_profile=runner.STORAGE_PROFILES[1], ordering_mode='recovery',
                deployment=d, causal_trace={'detail_stride':1,'max_events':100000})
            self.assertEqual(r['status'], 'captured', r.get('error'))
            self.assertNotIn('observer_receipt_authentication', r)
            self.assertFalse(list((out/'trial').glob('guest-*')))
            r = json.loads(json.dumps(dict(r, nonce=d.nonce)))
            r = common_capture.verify_captured(out, r, 'delugi', dict(binary=binary, build_receipt=receipt))
            self.assertEqual(r['status'], 'passed')
            self.assertEqual(len(r['cohort_authentication']), 4)
            self.assertEqual(r['cohort']['scheduled'], 200)
            self.assertEqual(r['cohort']['completed'], 200)


if __name__ == '__main__':
    unittest.main()

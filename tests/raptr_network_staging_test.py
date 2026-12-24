"""Exercise the calibration layout with the actual live disk sampler."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
import common_cloud_worker as worker
import run_raptr_shared_local as native


class RaptrNetworkStaging(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.enterContext(patch.object(worker, 'PREFIX', str(base / 'run-')))
        self.artifact = base / 'published'
        self.files = {}
        for name in ('remote_worker.py', 'linux_netem.py', 'linux_egress.py'):
            relative = 'source/scripts/' + name
            target = self.artifact / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((SCRIPTS / name).read_bytes())
            self.files[relative] = native.file_record(target)
        worker.write(self.artifact / 'manifest.json',
                     dict(format='delugi-common-artifact-v1', protocols=['delugi', 'raptr'],
                          files=self.files))
        self.request = dict(action='stage-raptr-network', nonce='a' * 32, artifact=str(self.artifact))
        self.root = worker.root_for(self.request['nonce'])

    def test_helpers_are_accounted_for_and_echo_state_is_local(self):
        # Key generation already took the lifecycle lock on the first host.
        with worker.locked(self.root):
            pass
        self.assertTrue(worker.rpc(self.request)['staged'])
        scripts = self.root / 'controller/scripts'
        size = sum(item['bytes'] for item in self.files.values())
        for name, expected in self.files.items():
            src = self.artifact / name
            target = scripts / src.name
            self.assertFalse(src.samefile(target))
            self.assertEqual(native.file_record(target), expected)
        (scripts / 'echo-test.json').write_bytes(b'{}')
        self.assertFalse((self.artifact / 'source/scripts/echo-test.json').exists())
        self.assertEqual(native.sampled_run_bytes(self.root, size + 2), size + 2)
        with self.assertRaisesRegex(RuntimeError, 'disk envelope'):
            native.sampled_run_bytes(self.root, size + 1)
        with self.assertRaises(FileExistsError):
            worker.rpc(self.request)

    def test_legacy_link_remains_forbidden(self):
        self.root.mkdir()
        (self.root / 'controller').symlink_to(self.artifact / 'source')
        with self.assertRaisesRegex(ValueError, 'unexpected symlink'):
            native.sampled_run_bytes(self.root, 10**6)
        with self.assertRaises(FileExistsError):
            worker.rpc(self.request)

    def test_reject_modified_or_linked_helper(self):
        source = self.artifact / 'source/scripts/remote_worker.py'
        raw = source.read_bytes()
        source.write_bytes(b'!' + raw[1:])
        with self.assertRaisesRegex(ValueError, 'changed'):
            worker.rpc(self.request)
        source.unlink()
        source.symlink_to(SCRIPTS / source.name)
        with self.assertRaisesRegex(ValueError, 'symlinked'):
            worker.rpc(dict(self.request, nonce='b' * 32))

    def test_no_staging_after_abort_or_prepare(self):
        self.root.mkdir()
        worker.write(self.root / 'aborted.json', {})
        with self.assertRaisesRegex(ValueError, 'aborted'):
            worker.rpc(self.request)
        request = dict(self.request, nonce='c' * 32)
        root = worker.root_for(request['nonce'])
        root.mkdir()
        worker.write(root / 'request.json', {})
        with self.assertRaisesRegex(ValueError, 'after prepare'):
            worker.rpc(request)
        self.assertFalse((root / 'controller').exists())

    def test_arm_is_complete_at_first_visibility_and_retry_keeps_epoch(self):
        self.root.mkdir()
        worker.write(self.root / 'request.json', dict(protocol='raptr', configuration_sha256='c' * 64))
        worker.write(self.root / 'config.json', dict(run_id='d' * 64))
        link = os.link
        seen = []

        def observe(source, destination):
            self.assertFalse(destination.exists())
            link(source, destination)
            seen.append(worker.read(destination))

        with patch.object(worker, 'ready'), patch.object(worker.os, 'link', side_effect=observe):
            first = worker.arm(self.request)
            self.assertEqual(worker.arm(self.request), first)
        self.assertEqual(seen, [first])
        self.assertFalse(list(self.root.glob('*.pending')))

    def test_arm_cannot_replace_an_existing_path(self):
        self.root.mkdir()
        worker.write(self.root / 'request.json', dict(protocol='raptr', configuration_sha256='c' * 64))
        worker.write(self.root / 'config.json', dict(run_id='d' * 64))
        (self.root / 'arm.json').symlink_to(self.root / 'missing')
        with patch.object(worker, 'ready'), self.assertRaises(FileExistsError):
            worker.arm(self.request)
        self.assertTrue((self.root / 'arm.json').is_symlink())
        self.assertFalse((self.root / 'missing').exists())
        self.assertFalse(list(self.root.glob('*.pending')))


if __name__ == '__main__':
    unittest.main()

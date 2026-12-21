"""Python runtime isolation tests. Never update packages or create cloud resources."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'benchmark'))
from bench import python_snapshot as snapshot


class LibraryManifest(unittest.TestCase):
    def test_cache_independent_content_and_file_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            module = root / 'module.py'
            module.write_text('x = 1')
            expected = snapshot.library_digest(root)
            (root / '__pycache__').mkdir()
            (root / '__pycache__/module.pyc').write_bytes(b'cache')
            self.assertEqual(snapshot.library_digest(root), expected)
            module.write_text('x = 2')
            self.assertNotEqual(snapshot.library_digest(root), expected)
            module.write_text('x = 1')
            module.rename(root / 'other.py')
            self.assertNotEqual(snapshot.library_digest(root), expected)
            module.symlink_to(root / 'other.py')
            with self.assertRaisesRegex(ValueError, 'linked file'):
                snapshot.library_digest(root)

    def test_partially_updated_packages_rejected(self):
        for rows in (['installed a']*3, ['installed a']*3 + ['installed b'], ['unpacked a']*4):
            with patch.object(snapshot.subprocess, 'check_output', return_value='\n'.join(rows)):
                with self.assertRaisesRegex(RuntimeError, 'inconsistent'):
                    snapshot.revision()


@unittest.skipUnless(sys.platform == 'linux' and Path('/etc/debian_version').is_file()
                     and Path(sys.executable).resolve() == Path('/usr/bin') / snapshot.MINOR,
                     'requires the Debian/Ubuntu system Python')
class IsolatedInterpreter(unittest.TestCase):
    def test_real_private_interpreter_and_supervisor(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        prefix = root / 'runtime'
        initial = snapshot.create(prefix)
        binary = Path(initial['path'])
        self.assertFalse(binary.samefile(sys.executable))
        with self.assertRaises(FileExistsError):
            snapshot.create(prefix)
        probe = """import sys, json
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from bench.python_snapshot import inspect
print(json.dumps(inspect(Path(sys.prefix))))"""
        observed = subprocess.check_output(
            [binary, '-I', '-B', '-c', probe, str(ROOT/'benchmark')], cwd=root)
        self.assertEqual(json.loads(observed), {k:v for k,v in initial.items() if k != 'package'})
        # Simple-IT invokes its transcript checker through a python3 symlink.
        alias = root / 'python3'
        alias.symlink_to(binary)
        self.assertEqual(subprocess.check_output(
            [alias, '-c', 'import sys, ssl, sqlite3; print(sys.prefix)'],
            text=True, cwd=root).strip(), str(prefix))

        request = dict(action='run', nonce=uuid.uuid4().hex, binary=str(binary),
                       binary_sha256=initial['sha256'], directory=str(root),
                       state=str(root/'state.json'), max_runtime_seconds=20,
                       arguments=['-c', 'import ssl, sqlite3, sys; print(sys.prefix)'],
                       budget=dict(cpus=[min(os.sched_getaffinity(0))], enforcement='dedicated_host',
                                   memory_bytes=os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES')))
        def run():
            return subprocess.run([binary, ROOT/'scripts/remote_worker.py'], input=json.dumps(request),
                                  capture_output=True, text=True, timeout=30, cwd=root)
        completed = run()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.splitlines()[0], str(prefix))
        self.assertTrue(json.loads(completed.stdout.splitlines()[-1])['owned_group_cleanup']['group_empty'])
        request.update(state=str(root/'rejected.json'), binary_sha256='0'*64)
        rejected = run()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn('does not match declared artifact', rejected.stderr)
        self.assertFalse(Path(request['state']).exists())

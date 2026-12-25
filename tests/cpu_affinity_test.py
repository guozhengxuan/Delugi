"""Local CPU pilot regression tests. The Linux smoke test creates only local processes."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'scripts'), str(ROOT/'benchmark')]
import remote_worker as worker


def budget(n):
    return dict(cpus=list(range(8)), memory_bytes=32*2**30, enforcement='dedicated_host',
                affinity=dict(trial_vcpus=n, trial_id='b'*24, config_sha256='c'*64, replica=0))


PAIRS = [[0,4], [1,5], [2,6], [3,7]]


class CpuAffinity(unittest.TestCase):
    def test_siblings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(8):
                path = root/f'cpu{i}/topology/thread_siblings_list'
                path.parent.mkdir(parents=True)
                path.write_text(f'{i%4},{4+i%4}\n')
            self.assertEqual(worker.sibling_pairs(range(8), root), PAIRS)
            for malformed in ['7', '0,4', '7-9', '', '3,3']:
                path.write_text(malformed)
                with self.assertRaises(ValueError):
                    worker.sibling_pairs(range(8), root)

    def test_require_exact_envelope(self):
        for change in (dict(enforcement='cgroup'), dict(memory_bytes=16*2**30),
                       dict(cpus=[0,1,2,3]), dict(affinity=dict(trial_vcpus=4.0))):
            with self.assertRaises(ValueError):
                worker.trial_budget(dict(budget(4), **change), range(8))
        with self.assertRaises(ValueError):
            worker.trial_budget(budget(4), range(7))
        with patch.object(worker, 'sibling_pairs', return_value=PAIRS):
            full = budget(4)
            sub, audit = worker.trial_budget(full, range(8))
            self.assertEqual(sub['cpus'], [0,1,4,5])
            self.assertEqual(audit['mask'], sub['cpus'])
            self.assertEqual(full, budget(4))

    @unittest.skipUnless(sys.platform == 'linux' and set(range(8)) <= os.sched_getaffinity(0),
                         'requires a local Linux guest with at least eight allowed logical CPUs')
    def test_linux_process_tree(self):
        # Virtualized local runners can hide SMT. Only topology and available
        # machine RAM are fixtures. Kernel masks and /proc sampling are real.
        original = os.sched_getaffinity(0)
        self.addCleanup(os.sched_setaffinity, 0, original)
        os.sched_setaffinity(0, range(8))
        for n in (4, 8):
            with tempfile.TemporaryDirectory() as tmp:
                request = dict(nonce='test', binary=sys.executable, binary_sha256=worker.sha(sys.executable),
                               directory=tmp, state=tmp+'/state.json', budget=budget(n),
                               max_runtime_seconds=8, arguments=['-c', """
import os, time, threading, json
t = threading.Thread(target=lambda: time.sleep(1.4))
t.start()
pid = os.fork()
if not pid:
    with open('grandchild.json', 'w') as f:
        json.dump(sorted(os.sched_getaffinity(0)), f)
    time.sleep(1.2)
    os._exit(0)
os.waitpid(pid, 0)
t.join()
"""])
                output = io.StringIO()
                with contextlib.redirect_stdout(output), patch.object(worker, 'sibling_pairs', return_value=PAIRS), \
                     patch.object(worker.os, 'sysconf', side_effect=lambda k: {'SC_PAGE_SIZE':4096, 'SC_PHYS_PAGES':4194304}[k]):
                    self.assertEqual(worker.process_run(request), 0)
                obs = json.loads(output.getvalue())['effective_budget']['affinity']
                self.assertGreaterEqual(obs['max_processes'], 2)
                self.assertGreaterEqual(obs['max_threads'], 3)
                self.assertGreaterEqual(obs['samples'], 2)
                self.assertEqual(json.loads(Path(tmp,'grandchild.json').read_text()), obs['mask'])
                self.assertEqual(len(obs['mask']), n)
                self.assertEqual(os.sched_getaffinity(0), set(range(8)))

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux /proc')
    def test_drift_fails(self):
        with self.assertRaisesRegex(RuntimeError, 'affinity drift'):
            worker.sample_affinity(dict(mask=[]), os.getpgrp())


if __name__ == '__main__':
    unittest.main()

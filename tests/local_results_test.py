import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from local_results import new_run_path


class LocalResultsTest(unittest.TestCase):
    def test_distinct_runs_and_explicit_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            with patch.dict(os.environ, {'XDG_STATE_HOME': str(base), 'DELUGI_RESULTS_DIR': ''}):
                first = new_run_path('network')
                self.assertEqual(first.parent, base / 'delugi/results')
                self.assertNotEqual(first, new_run_path('network'))
                self.assertFalse(first.exists())
                self.assertEqual(first.parent.stat().st_mode & 0o077, 0)
            with patch.dict(os.environ, {'DELUGI_RESULTS_DIR': str(base / 'runs')}):
                self.assertEqual(new_run_path('network').parent, base / 'runs')

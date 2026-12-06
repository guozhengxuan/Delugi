"""Run the frozen v1 oracle suite against the current checkout layout."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest

BENCHMARK = Path(__file__).resolve().parents[1] / "benchmark"
ORACLES = BENCHMARK / "fixtures" / "counterparts" / "gemini"


class FrozenGeminiOracles(unittest.TestCase):
    def test_published_files(self):
        rows = (ORACLES / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(rows), 9)
        for row in rows:
            expected, filename = row.split()
            with self.subTest(filename=filename):
                self.assertEqual(hashlib.sha256((ORACLES / filename).read_bytes()).hexdigest(), expected)

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "frozen oracles require cryptography")
    def test_frozen_suite(self):
        spec = importlib.util.spec_from_file_location("frozen_gemini_v1", ORACLES / "test_oracles.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temp:
            # The frozen verifier and its reference data use the original directory name.
            module.REPO_DIR = Path(temp)
            (module.REPO_DIR / "benchmarks").symlink_to(BENCHMARK, target_is_directory=True)
            module.ORACLE_DIR = ORACLES
            suite = unittest.defaultTestLoader.loadTestsFromModule(module)
            self.assertEqual(suite.countTestCases(), 6)
            log = io.StringIO()
            result = unittest.TextTestRunner(stream=log).run(suite)
            self.assertTrue(result.wasSuccessful(), log.getvalue())
            self.assertEqual(result.testsRun, 6)
            self.assertFalse(result.skipped)

from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import counterpart_artifacts as artifacts


class UnifiedReceiptTest(unittest.TestCase):
    def test_native_profile_requires_the_whole_inventory_lock_features_and_binaries(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            lock = root / 'core/build/Cargo.lock'
            lock.parent.mkdir(parents=True)
            lock.write_text('lock')
            sources = {'src/lib.rs': 'a', 'core/simple-it/Cargo.toml': 'b'}
            receipt = root / 'unified-build.json'
            native = 'simpleit-mempool-native'
            record = {'format': artifacts.UNIFIED_FORMAT, 'status': 'built',
                      'lock_sha256': artifacts.digest(lock), 'sources': dict(sources),
                      'compiled_features': {native: ['benchmark']}, 'artifacts': {}}
            for name in ('simpleit-node', native):
                binary = root / name
                binary.write_text(name)
                binary.chmod(0o700)
                record['artifacts'][name] = {'file': name, 'bytes': binary.stat().st_size,
                                            'sha256': artifacts.digest(binary)}

            def select(value):
                receipt.write_text(json.dumps(value))
                return artifacts.verify_receipt(receipt, 'simpleit-mempool', source_root=root)[0]

            with patch('build_unified_native.inputs', return_value=sources):
                self.assertEqual(select(record)['node'], root / native)
                for field, key in [('sources', 'src/lib.rs'), ('compiled_features', native),
                                   ('artifacts', native)]:
                    with self.subTest(missing=field):
                        incomplete = deepcopy(record)
                        del incomplete[field][key]
                        with self.assertRaises(ValueError):
                            select(incomplete)
                wrong_lock = dict(record, lock_sha256='incorrect')
                with self.assertRaisesRegex(ValueError, 'lock'):
                    select(wrong_lock)
                (root / native).write_text('other')
                with self.assertRaisesRegex(ValueError, 'executable'):
                    select(record)

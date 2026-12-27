import hashlib
from pathlib import Path
import tempfile
import unittest

from tools.audit_assets import compare, inventory


class AssetAuditTests(unittest.TestCase):
    def test_inventory_hashes_bytes_without_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested = root / 'nested'
            nested.mkdir()
            (nested / 'sample.bin').write_bytes(b'example')
            self.assertEqual(inventory(root), {'nested/sample.bin': {
                'bytes': 7, 'sha256': hashlib.sha256(b'example').hexdigest()}})

    def test_inventory_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'target').write_bytes(b'example')
            (root / 'link').symlink_to(root / 'target')
            with self.assertRaises(ValueError):
                inventory(root)

    def test_inventory_rejects_missing_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                inventory(Path(directory) / 'missing')

    def test_compare_detects_changes_and_unexpected_files(self):
        entry = {'bytes': 1, 'sha256': 'a' * 64}
        changed = {'bytes': 1, 'sha256': 'b' * 64}
        self.assertEqual(compare({'changed': changed, 'added': entry},
                                 {'changed': entry, 'removed': entry}),
                         ['unexpected asset: added', 'missing asset: removed',
                          'content mismatch: changed'])
        self.assertEqual(compare({'ok': entry}, {'ok': entry}), [])

    def test_compare_rejects_invalid_manifest(self):
        with self.assertRaises(ValueError):
            compare({}, {'../outside': {'bytes': 0, 'sha256': 'a' * 64}})
        with self.assertRaises(ValueError):
            compare({}, {'bad': {'bytes': 0, 'sha256': 'unknown'}})


if __name__ == '__main__':
    unittest.main()

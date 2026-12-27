import json
from pathlib import Path
import tempfile
import unittest

from tools import audit_assets
from tools.check_release import check


class ReleaseGateTests(unittest.TestCase):
    def test_missing_prerequisites_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            errors = check(Path(directory), {})
            self.assertTrue(any('wrapper' in e for e in errors))
            self.assertTrue(any('manifest' in e for e in errors))
            self.assertTrue(any('KEYSTORE' in e for e in errors))

    def test_reviewed_fixture_passes_and_modification_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / 'gradle/wrapper'
            config.mkdir(parents=True)
            wrapper = config / 'gradle-wrapper.properties'
            wrapper.write_text('distributionSha256Sum=' + 'a' * 64 + '\n')
            assets = root / 'app/src/main/assets'
            assets.mkdir(parents=True)
            payload = assets / 'fixture.txt'
            payload.write_text('inert test fixture')
            (root / 'release-assets.sha256.json').write_text(json.dumps(audit_assets.inventory(assets)))
            variables = {name: 'fixture' for name in ('REBIRTH_RELEASE_KEYSTORE',
                         'REBIRTH_RELEASE_STORE_PASSWORD', 'REBIRTH_RELEASE_KEY_ALIAS',
                         'REBIRTH_RELEASE_KEY_PASSWORD', 'REBIRTH_VERSION_NAME')}
            variables['REBIRTH_VERSION_CODE'] = '1'
            self.assertEqual(check(root, variables), [])
            payload.write_text('changed')
            self.assertIn('content mismatch: fixture.txt', check(root, variables))
            variables['REBIRTH_VERSION_CODE'] = '-1'
            self.assertTrue(any('version code' in e for e in check(root, variables)))


if __name__ == '__main__':
    unittest.main()

import hashlib
from pathlib import Path
import tempfile
import unittest
import zipfile

from tools.stage_beta_artifact import extract_reviewed_apk, verify_identity, verify_provenance


class BetaArtifactTests(unittest.TestCase):
    def setUp(self):
        self.repo = "owner/example"
        self.commit = "a" * 40
        self.run = {"id": 1, "status": "completed", "conclusion": "success",
                    "head_sha": self.commit, "head_repository": {"full_name": self.repo}}
        self.artifact = {"id": 2, "expired": False, "size_in_bytes": 100,
                         "workflow_run": {"id": 1, "head_sha": self.commit}}

    def test_provenance(self):
        verify_provenance(self.run, self.artifact, self.repo, self.commit, "1", "2")

    def test_wrong_run_and_commit_rejected(self):
        self.artifact["workflow_run"]["head_sha"] = "b" * 40
        with self.assertRaises(ValueError):
            verify_provenance(self.run, self.artifact, self.repo, self.commit, "1", "2")

    def test_unsuccessful_run_rejected(self):
        self.run["conclusion"] = "failure"
        with self.assertRaises(ValueError):
            verify_provenance(self.run, self.artifact, self.repo, self.commit, "1", "2")

    def test_archive_integrity_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "artifact.zip"
            output = root / "verified.apk"
            fixture = b"inert test fixture, not an APK"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("app-release.apk", fixture)
            extract_reviewed_apk(archive, output, hashlib.sha256(fixture).hexdigest())
            self.assertEqual(output.read_bytes(), fixture)
            output.unlink()
            with self.assertRaises(ValueError):
                extract_reviewed_apk(archive, output, "0" * 64)
            self.assertFalse(output.exists())

    def test_extra_members_and_bad_path_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "artifact.zip"
            output = root / "verified.apk"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("../app-release.apk", b"inert")
                z.writestr("app-release.apk", b"inert")
            with self.assertRaises(ValueError):
                extract_reviewed_apk(archive, output, "0" * 64)
            self.assertFalse(output.exists())

    def test_identity(self):
        signer = "a" * 64
        certs = f"Signer #1 certificate SHA-256 digest: {signer}\n"
        badging = "package: name='com.example' versionCode='2' versionName='beta'\n"
        verify_identity(certs, badging, signer, "com.example", "beta", "2")
        with self.assertRaises(ValueError):
            verify_identity(certs, badging, "b" * 64, "com.example", "beta", "2")
        with self.assertRaises(ValueError):
            verify_identity(certs, badging, signer, "com.example", "wrong", "2")
        with self.assertRaises(ValueError):
            verify_identity(certs + certs, badging, signer, "com.example", "beta", "2")

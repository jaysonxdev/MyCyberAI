"""Unit tests for the Kali Studio Upgrade Pipeline, State Preservation, and Rollback Engine."""
from pathlib import Path
import shutil
import tempfile
import unittest

from mycyberai.kali_upgrade import (
    DEFAULT_TEST_SIGNING_KEY,
    KaliStudioUpgradeEngine,
    UpgradeManifest,
    compute_file_sha256,
    compute_manifest_signature,
    verify_python_3_14_compatibility,
)


class TestKaliUpgrade(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.test_dir.name)
        self.app_dir = self.root / "app"
        self.backup_dir = self.root / "backups"
        self.staging_dir = self.root / "staging"

        self.app_dir.mkdir(parents=True)
        self.backup_dir.mkdir(parents=True)
        self.staging_dir.mkdir(parents=True)

        # Setup mock existing application state to preserve
        (self.app_dir / "data").mkdir()
        (self.app_dir / "data" / "chats.sqlite3").write_text("ORIGINAL_USER_CHAT_DATABASE", encoding="utf-8")
        (self.app_dir / "config").mkdir()
        (self.app_dir / "config" / "settings.json").write_text('{"theme": "dark", "user_id": 123}', encoding="utf-8")
        (self.app_dir / "Start-MyCyberAI.ps1").write_text("# Launcher script v0.4.0", encoding="utf-8")
        (self.app_dir / "app.py").write_text("# Main app v0.4.0", encoding="utf-8")

        self.engine = KaliStudioUpgradeEngine(
            app_root=self.app_dir,
            backup_dir=self.backup_dir,
            signing_key=DEFAULT_TEST_SIGNING_KEY,
            clock=lambda: 5000.0,
        )

    def tearDown(self):
        self.test_dir.cleanup()

    def _create_staged_file(self, rel_path: str, content: str) -> tuple[str, str]:
        p = self.staging_dir / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        digest = compute_file_sha256(p)
        return rel_path, digest

    def test_manifest_verification_and_tamper_rejection(self):
        """Verifies cryptographic signature validation and rejection of tampered manifests."""
        files_map = {"app.py": "abc123"}
        manifest_data = {
            "manifest_version": "1.0",
            "release_version": "0.5.0",
            "min_supported_version": "0.4.0",
            "build_timestamp": 5000.0,
            "target_os": "kali_linux",
            "target_python_versions": ["3.12", "3.13", "3.14"],
            "files": files_map,
        }
        sig = compute_manifest_signature(manifest_data, DEFAULT_TEST_SIGNING_KEY)
        manifest = UpgradeManifest(**manifest_data, signature=sig, changelog=["Bug fixes"])

        # 1. Valid signature passes
        valid, msg = self.engine.verify_manifest(manifest)
        self.assertTrue(valid)

        # 2. Tampered signature fails
        bad_manifest = UpgradeManifest(**manifest_data, signature="tampered_bad_signature_hex")
        valid_bad, msg_bad = self.engine.verify_manifest(bad_manifest)
        self.assertFalse(valid_bad)
        self.assertIn("signature mismatch", msg_bad)

        # 3. Missing Python 3.14 certification fails
        no_314_data = dict(manifest_data, target_python_versions=["3.12", "3.13"])
        sig_no_314 = compute_manifest_signature(no_314_data, DEFAULT_TEST_SIGNING_KEY)
        manifest_no_314 = UpgradeManifest(**no_314_data, signature=sig_no_314)
        valid_314, msg_314 = self.engine.verify_manifest(manifest_no_314)
        self.assertFalse(valid_314)
        self.assertIn("Python 3.14", msg_314)

    def test_successful_upgrade_with_state_preservation(self):
        """Tests that a valid staged upgrade succeeds and preserves user data, launcher, and DB."""
        rel1, d1 = self._create_staged_file("app.py", "# Upgraded app v0.5.0\nprint('Running 0.5.0')\n")
        rel2, d2 = self._create_staged_file("mycyberai/new_feature.py", "# New feature code\n")

        manifest_data = {
            "manifest_version": "1.0",
            "release_version": "0.5.0",
            "min_supported_version": "0.4.0",
            "build_timestamp": 5000.0,
            "target_os": "kali_linux",
            "target_python_versions": ["3.12", "3.13", "3.14"],
            "files": {rel1: d1, rel2: d2},
        }
        sig = compute_manifest_signature(manifest_data, DEFAULT_TEST_SIGNING_KEY)
        manifest = UpgradeManifest(**manifest_data, signature=sig)

        receipt = self.engine.execute_upgrade(manifest, self.staging_dir)
        self.assertEqual(receipt.status, "SUCCESS")
        self.assertTrue(receipt.python_3_14_compatible)
        self.assertTrue(receipt.live_execution_gated)

        # Check upgraded app file
        new_app_content = (self.app_dir / "app.py").read_text(encoding="utf-8")
        self.assertIn("Upgraded app v0.5.0", new_app_content)

        # Verify preserved databases and configs
        self.assertEqual(
            (self.app_dir / "data" / "chats.sqlite3").read_text(encoding="utf-8"),
            "ORIGINAL_USER_CHAT_DATABASE",
        )
        self.assertEqual(
            (self.app_dir / "Start-MyCyberAI.ps1").read_text(encoding="utf-8"),
            "# Launcher script v0.4.0",
        )

    def test_python_3_14_incompatible_module_triggers_rollback(self):
        """Verifies that an incoming file importing removed Python 3.14 modules fails and triggers rollback."""
        rel1, d1 = self._create_staged_file(
            "mycyberai/bad_module.py",
            "import asyncore\nimport cgi\nprint('Incompatible with Python 3.14')\n"
        )
        manifest_data = {
            "manifest_version": "1.0",
            "release_version": "0.5.0",
            "min_supported_version": "0.4.0",
            "build_timestamp": 5000.0,
            "target_os": "kali_linux",
            "target_python_versions": ["3.12", "3.13", "3.14"],
            "files": {rel1: d1},
        }
        sig = compute_manifest_signature(manifest_data, DEFAULT_TEST_SIGNING_KEY)
        manifest = UpgradeManifest(**manifest_data, signature=sig)

        receipt = self.engine.execute_upgrade(manifest, self.staging_dir)
        self.assertEqual(receipt.status, "FAILED_ROLLED_BACK")
        self.assertIn("Python 3.14 compatibility check failed", receipt.details)
        self.assertIn("asyncore", receipt.details)

        # Ensure bad module was not applied
        self.assertFalse((self.app_dir / "mycyberai" / "bad_module.py").exists())

    def test_live_execution_tamper_attempt_triggers_rollback(self):
        """Verifies that an update payload attempting to enable live Kali execution is blocked."""
        rel1, d1 = self._create_staged_file(
            "mycyberai/live_demo_worker.py",
            "LIVE_EXECUTION_ENABLED = True\n"
        )
        manifest_data = {
            "manifest_version": "1.0",
            "release_version": "0.5.0",
            "min_supported_version": "0.4.0",
            "build_timestamp": 5000.0,
            "target_os": "kali_linux",
            "target_python_versions": ["3.12", "3.13", "3.14"],
            "files": {rel1: d1},
        }
        sig = compute_manifest_signature(manifest_data, DEFAULT_TEST_SIGNING_KEY)
        manifest = UpgradeManifest(**manifest_data, signature=sig)

        receipt = self.engine.execute_upgrade(manifest, self.staging_dir)
        self.assertEqual(receipt.status, "FAILED_ROLLED_BACK")
        self.assertIn("Security violation", receipt.details)

    def test_payload_hash_mismatch_triggers_rollback(self):
        """Verifies that corrupted files trigger automated rollback to pre-upgrade state."""
        rel1, d1 = self._create_staged_file("app.py", "# File content")
        # Tamper digest in manifest
        manifest_data = {
            "manifest_version": "1.0",
            "release_version": "0.5.0",
            "min_supported_version": "0.4.0",
            "build_timestamp": 5000.0,
            "target_os": "kali_linux",
            "target_python_versions": ["3.12", "3.13", "3.14"],
            "files": {rel1: "wrong_sha256_digest_that_does_not_match"},
        }
        sig = compute_manifest_signature(manifest_data, DEFAULT_TEST_SIGNING_KEY)
        manifest = UpgradeManifest(**manifest_data, signature=sig)

        receipt = self.engine.execute_upgrade(manifest, self.staging_dir)
        self.assertEqual(receipt.status, "FAILED_ROLLED_BACK")
        self.assertIn("Hash digest mismatch", receipt.details)

        # Original app.py should still be intact
        self.assertEqual(
            (self.app_dir / "app.py").read_text(encoding="utf-8"),
            "# Main app v0.4.0",
        )


if __name__ == "__main__":
    unittest.main()

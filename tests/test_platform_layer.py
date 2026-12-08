"""Unit and regression tests for MyCyberAI Platform Abstraction Layer."""

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from mycyberai.platform_layer.credentials import (
    LinuxTTYOwnerPresenceProvider,
    WindowsOwnerPresenceProvider,
    credential_ui_requested,
    get_owner_presence_provider,
    set_presence_double,
)
from mycyberai.platform_layer.identity import ServiceIdentity, get_current_identity
from mycyberai.platform_layer.paths import PlatformPaths, get_platform_paths
from mycyberai.platform_layer.process_monitor import LinuxProcessMonitor, get_process_monitor
from mycyberai.platform_layer.storage_security import (
    LinuxPOSIXStorageProvider,
    SecureStorageProvider,
    get_secure_storage_provider,
)
from mycyberai.platform_layer.system import (
    PlatformInfo,
    PlatformType,
    get_platform_info,
    is_linux,
    is_windows,
)


class TestPlatformDetection(unittest.TestCase):
    def test_platform_info(self):
        info = get_platform_info()
        self.assertIsInstance(info, PlatformInfo)
        self.assertIn(info.platform_type, (PlatformType.LINUX, PlatformType.WINDOWS, PlatformType.OTHER))
        if os.name == "nt":
            self.assertTrue(is_windows())
            self.assertFalse(is_linux())
            self.assertEqual(info.platform_type, PlatformType.WINDOWS)
        elif os.name == "posix":
            self.assertFalse(is_windows())


class TestPlatformPaths(unittest.TestCase):
    def test_paths_initialization(self):
        paths = get_platform_paths()
        self.assertIsInstance(paths, PlatformPaths)
        self.assertIsNotNone(paths.data_dir)
        self.assertIsNotNone(paths.run_dir)
        self.assertIsNotNone(paths.log_dir)
        self.assertIsNotNone(paths.auth_dir)
        self.assertIsNotNone(paths.ipc_socket_path)
        self.assertIsNotNone(paths.default_database_path)

    def test_custom_root_paths(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            custom = get_platform_paths(custom_root=Path(tmpdir))
            custom.ensure_directories()
            self.assertTrue(custom.data_dir.exists())
            self.assertTrue(custom.run_dir.exists())
            self.assertTrue(custom.log_dir.exists())
            self.assertTrue(custom.auth_dir.exists())


class TestServiceIdentity(unittest.TestCase):
    def test_identity_resolution(self):
        ident = get_current_identity()
        self.assertIsInstance(ident, ServiceIdentity)
        self.assertIsInstance(ident.user_name, str)
        self.assertGreater(len(ident.user_name), 0)


class TestPOSIXStorageEnvelope(unittest.TestCase):
    def setUp(self):
        self.provider = LinuxPOSIXStorageProvider()
        self.secret_bytes = b"\x01" * 32
        self.ident = "uid_1050"
        self.workspace = Path("/var/lib/mycyberai/workspace")
        self.readiness = "a" * 64

    def test_seal_and_unseal_secret(self):
        blob = self.provider.seal_key(
            secret=self.secret_bytes,
            identity_token=self.ident,
            workspace=self.workspace,
            readiness_sha256=self.readiness,
        )
        self.assertIsInstance(blob, bytes)
        self.assertGreater(len(blob), 32)

        recovered = self.provider.unseal_key(
            protected_blob=blob,
            identity_token=self.ident,
            workspace=self.workspace,
            readiness_sha256=self.readiness,
        )
        self.assertEqual(recovered, self.secret_bytes)

    def test_tamper_detection_mismatched_context(self):
        blob = self.provider.seal_key(
            secret=self.secret_bytes,
            identity_token=self.ident,
            workspace=self.workspace,
            readiness_sha256=self.readiness,
        )
        # Attempt to unseal with wrong identity token
        with self.assertRaises(PermissionError):
            self.provider.unseal_key(
                protected_blob=blob,
                identity_token="uid_9999",
                workspace=self.workspace,
                readiness_sha256=self.readiness,
            )

        # Attempt to unseal with wrong workspace
        with self.assertRaises(PermissionError):
            self.provider.unseal_key(
                protected_blob=blob,
                identity_token=self.ident,
                workspace=Path("/different/path"),
                readiness_sha256=self.readiness,
            )

    def test_invalid_key_length_rejected(self):
        with self.assertRaises(ValueError):
            self.provider.seal_key(
                secret=b"short_key",
                identity_token=self.ident,
                workspace=self.workspace,
                readiness_sha256=self.readiness,
            )


class TestOwnerPresence(unittest.TestCase):
    def test_presence_test_double_success(self):
        provider = LinuxTTYOwnerPresenceProvider()
        fake_result = {
            "version": 1,
            "method": "TEST_DOUBLE",
            "owner_uid": 1000,
            "action": "issue",
            "workspace": "/test",
            "readiness_sha256": "0" * 64,
        }
        with set_presence_double(lambda a, w, r: fake_result):
            res = provider.require_owner("issue", Path("/test"), "0" * 64)
            self.assertEqual(res, fake_result)

    def test_presence_denied_without_ui_flag(self):
        provider = LinuxTTYOwnerPresenceProvider()
        with self.assertRaises(PermissionError):
            provider.require_owner("issue", Path("/test"), "0" * 64)


if __name__ == "__main__":
    unittest.main()

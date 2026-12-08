"""Unit and Integration Tests for Android APK Security & Malware Investigation Engine.

Tests:
1. AndroidApkParser: Binary AXML, fallback plaintext, cert fingerprints, DEX strings, native libs.
2. ProvenanceClassifier: Verified official, identity mismatch spoofing, debug certs, Play Store installer.
3. AndroidMalwareDetector: Banking trojan heuristics, surveillance siphon, dynamic code loader, false-positive rationales.
4. AdbCommandValidator: Read-only command allowlist, destructive command rejection, shell injection prevention.
5. SimulatedAdbBridge & AndroidDeviceInspector: Posture audits, unauthorized device handling, non-destructive inventory.
6. AndroidApkAdapter: Tool registration, schema validation, safe simulation execution.
7. FastAPI REST Routes: /api/android endpoints via TestClient.
"""
from __future__ import annotations

import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
import zipfile

from fastapi.testclient import TestClient

from mycyberai.adapters.android_apk import AndroidApkAdapter
from mycyberai.adapters.registry import get_adapter, list_supported_adapters
from mycyberai.android_analyzer import (
    AdbCommandValidator,
    AdbDeviceState,
    AndroidApkParser,
    AndroidComponent,
    AndroidDeviceInspector,
    AndroidMalwareDetector,
    FindingConfidence,
    FindingSeverity,
    OFFICIAL_APP_REFERENCES,
    ProvenanceClassifier,
    ProvenanceStatus,
    SimulatedAdbBridge,
)
from mycyberai.android_routes import android_router
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.secure_workspace import (
    AnalysisState,
    FileType,
    QuarantineStorage,
    SecureWorkspaceManager,
)
from mycyberai.teaching_session import simplify_progressive


def create_test_apk_bytes(
    package_name: str = "com.example.testapp",
    version_code: str = "100",
    version_name: str = "1.0.0",
    min_sdk: str = "26",
    target_sdk: str = "34",
    permissions: list[str] | None = None,
    components: list[dict[str, str | bool]] | None = None,
    cert_bytes: bytes = b"DUMMY_CERTIFICATE_CONTENT",
    dex_strings: list[str] | None = None,
    native_libs: list[str] | None = None,
) -> bytes:
    """Constructs a valid in-memory APK zip with specified metadata."""
    perms = permissions or ["android.permission.INTERNET"]
    comps = components or [{"type": "activity", "name": ".MainActivity", "exported": True}]
    dex_strs = dex_strings or ["Hello Android World"]
    libs = native_libs or []

    manifest_xml = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{package_name}"
    android:versionCode="{version_code}"
    android:versionName="{version_name}">
    <uses-sdk android:minSdkVersion="{min_sdk}" android:targetSdkVersion="{target_sdk}" />
"""
    for p in perms:
        manifest_xml += f'    <uses-permission android:name="{p}" />\n'

    manifest_xml += '    <application android:label="Test App">\n'
    for c in comps:
        exp_str = "true" if c.get("exported", False) else "false"
        perm_attr = f' android:permission="{c.get("permission")}"' if c.get("permission") else ""
        manifest_xml += f'        <{c["type"]} android:name="{c["name"]}" android:exported="{exp_str}"{perm_attr} />\n'
    manifest_xml += "    </application>\n</manifest>"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_xml.encode("utf-8"))
        zf.writestr("META-INF/CERT.RSA", cert_bytes)
        
        dex_content = b"".join(s.encode("utf-8") + b"\x00" for s in dex_strs)
        zf.writestr("classes.dex", dex_content)

        for lib_path in libs:
            zf.writestr(f"lib/{lib_path}", b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)

    return buf.getvalue()


class TestAndroidApkParser(unittest.TestCase):
    """Unit tests for the pure-Python APK static parser."""

    def test_inspect_basic_apk(self):
        apk_data = create_test_apk_bytes(
            package_name="com.security.testlab",
            version_code="42",
            version_name="2.1.0",
            min_sdk="24",
            target_sdk="33",
            permissions=[
                "android.permission.INTERNET",
                "android.permission.ACCESS_FINE_LOCATION",
            ],
            components=[
                {"type": "activity", "name": ".MainActivity", "exported": True},
                {"type": "service", "name": ".BackgroundService", "exported": False},
            ],
            cert_bytes=b"MY_CUSTOM_DEVELOPER_KEY_RSA_BYTES",
            dex_strings=["https://api.testlab.com/v1", "getDeviceId"],
            native_libs=["arm64-v8a/libsecurity.so", "armeabi-v7a/libsecurity.so"],
        )

        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tmp:
            tmp.write(apk_data)
            tmp_path = Path(tmp.name)

        try:
            report = AndroidApkParser.inspect_apk(tmp_path)
            self.assertEqual(report.package_name, "com.security.testlab")
            self.assertEqual(report.version_code, "42")
            self.assertEqual(report.version_name, "2.1.0")
            self.assertEqual(report.min_sdk, "24")
            self.assertEqual(report.target_sdk, "33")
            self.assertIn("android.permission.ACCESS_FINE_LOCATION", report.permissions)
            self.assertIn("android.permission.ACCESS_FINE_LOCATION", report.dangerous_permissions)
            self.assertEqual(len(report.components), 2)
            self.assertEqual(report.exported_components_count, 1)
            self.assertIn("arm64-v8a", report.native_libraries)
            self.assertIn("libsecurity.so", report.native_libraries["arm64-v8a"])
            self.assertIn("getDeviceId", report.suspicious_dex_strings)
            self.assertNotEqual(report.signing_cert_sha256, "UNKNOWN")
            self.assertFalse(report.is_debug_signed)
        finally:
            if tmp_path.exists():
                tmp_path.unlink()

    def test_debug_certificate_detection(self):
        apk_data = create_test_apk_bytes(
            package_name="com.dev.prototype",
            cert_bytes=b"CN=Android Debug,O=Android,C=US\x00" * 4,
        )
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tmp:
            tmp.write(apk_data)
            tmp_path = Path(tmp.name)

        try:
            report = AndroidApkParser.inspect_apk(tmp_path)
            self.assertTrue(report.is_debug_signed)
            self.assertEqual(report.provenance, ProvenanceStatus.THIRD_PARTY_SIDELOADED)
            # Should have informational finding for debug certificate
            debug_findings = [f for f in report.findings if f["id"] == "AND-INFO-006"]
            self.assertEqual(len(debug_findings), 1)
            self.assertEqual(debug_findings[0]["severity"], "INFORMATIONAL")
        finally:
            if tmp_path.exists():
                tmp_path.unlink()


class TestProvenanceClassifier(unittest.TestCase):
    """Unit tests for cryptographic provenance classification."""

    def test_verified_official_whatsapp(self):
        ref = OFFICIAL_APP_REFERENCES["com.whatsapp"]
        status, details = ProvenanceClassifier.classify(
            package_name="com.whatsapp",
            signing_cert_sha256=ref.official_sha256_cert,
            is_debug_signed=False,
        )
        self.assertEqual(status, ProvenanceStatus.VERIFIED_OFFICIAL)
        self.assertIn("Verified authentic identity", details)
        self.assertIn("WhatsApp LLC", details)

    def test_identity_mismatch_impersonation(self):
        # Rogue APK claims to be WhatsApp but signed with rogue key
        rogue_cert = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
        status, details = ProvenanceClassifier.classify(
            package_name="com.whatsapp",
            signing_cert_sha256=rogue_cert,
            is_debug_signed=False,
        )
        self.assertEqual(status, ProvenanceStatus.IDENTITY_MISMATCH)
        self.assertIn("CRITICAL IDENTITY MISMATCH", details)
        self.assertIn("repacking or spoofing", details)

    def test_play_store_installed_package(self):
        status, details = ProvenanceClassifier.classify(
            package_name="com.custom.utility",
            signing_cert_sha256="abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            is_debug_signed=False,
            installer_package="com.android.vending",
        )
        self.assertEqual(status, ProvenanceStatus.KNOWN_INSTALLER)
        self.assertIn("Google Play Store", details)

    def test_sideloaded_third_party_app(self):
        status, details = ProvenanceClassifier.classify(
            package_name="com.unknown.sideload",
            signing_cert_sha256="abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            is_debug_signed=False,
            installer_package=None,
        )
        self.assertEqual(status, ProvenanceStatus.THIRD_PARTY_SIDELOADED)
        self.assertIn("sideloaded", details.lower())


class TestAndroidMalwareDetector(unittest.TestCase):
    """Unit tests for explainable malware indicators correlation."""

    def test_banking_trojan_overlay_pattern(self):
        manifest_meta = {
            "package_name": "com.rogue.bankingfake",
            "permissions": [
                "android.permission.INTERNET",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.RECEIVE_SMS",
            ],
            "components": [
                AndroidComponent(
                    component_type="service",
                    name="com.rogue.bankingfake.MyAccessibilityService",
                    exported=True,
                    permission="android.permission.BIND_ACCESSIBILITY_SERVICE",
                )
            ],
        }
        findings = AndroidMalwareDetector.evaluate(
            manifest_meta=manifest_meta,
            cert_sha256="deadbeef" * 8,
            is_debug_signed=False,
            provenance=ProvenanceStatus.THIRD_PARTY_SIDELOADED,
            dex_strings=["AccessibilityService", "sendTextMessage"],
            native_libs={},
        )
        finding_ids = [f.id for f in findings]
        self.assertIn("AND-HIGH-002", finding_ids)
        bank_finding = next(f for f in findings if f.id == "AND-HIGH-002")
        self.assertEqual(bank_finding.severity, FindingSeverity.HIGH)
        self.assertGreater(len(bank_finding.benign_explanations), 0)
        self.assertIn("password manager", bank_finding.benign_explanations[0].lower())
        self.assertTrue(len(bank_finding.recommended_manual_verification) > 10)

    def test_surveillance_permission_siphon(self):
        manifest_meta = {
            "package_name": "com.spyware.tracker",
            "permissions": [
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.ACCESS_BACKGROUND_LOCATION",
            ],
            "components": [],
        }
        findings = AndroidMalwareDetector.evaluate(
            manifest_meta=manifest_meta,
            cert_sha256="cafebabe" * 8,
            is_debug_signed=False,
            provenance=ProvenanceStatus.THIRD_PARTY_SIDELOADED,
            dex_strings=[],
            native_libs={},
        )
        finding_ids = [f.id for f in findings]
        self.assertIn("AND-MED-003", finding_ids)
        spy_finding = next(f for f in findings if f.id == "AND-MED-003")
        self.assertEqual(spy_finding.severity, FindingSeverity.MEDIUM)
        self.assertIn("social media", spy_finding.benign_explanations[0].lower())

    def test_dynamic_class_loader_dropper(self):
        manifest_meta = {
            "package_name": "com.loader.dropper",
            "permissions": [
                "android.permission.INTERNET",
                "android.permission.REQUEST_INSTALL_PACKAGES",
            ],
            "components": [],
        }
        findings = AndroidMalwareDetector.evaluate(
            manifest_meta=manifest_meta,
            cert_sha256="12345678" * 8,
            is_debug_signed=False,
            provenance=ProvenanceStatus.THIRD_PARTY_SIDELOADED,
            dex_strings=["DexClassLoader", "PathClassLoader"],
            native_libs={},
        )
        finding_ids = [f.id for f in findings]
        self.assertIn("AND-HIGH-004", finding_ids)
        loader_finding = next(f for f in findings if f.id == "AND-HIGH-004")
        self.assertEqual(loader_finding.severity, FindingSeverity.HIGH)


class TestAdbCommandValidator(unittest.TestCase):
    """Unit tests for ADB read-only non-destructive enforcement."""

    def test_allowed_read_only_commands(self):
        valid_cmds = [
            "devices",
            "adb devices",
            "adb shell getprop ro.build.version.release",
            "getprop ro.product.model",
            "adb shell pm list packages -3 -f -u",
            "pm get-install-source com.whatsapp",
            "dumpsys package com.example",
            "settings get global install_non_market_apps",
            "adb shell settings get global development_settings_enabled",
        ]
        for cmd in valid_cmds:
            try:
                AdbCommandValidator.validate_command(cmd)
            except ValueError as e:
                self.fail(f"Legitimate read-only command rejected: '{cmd}' -> {e}")

    def test_rejected_destructive_commands(self):
        dangerous_cmds = [
            "adb install evil.apk",
            "adb shell pm install payload.apk",
            "install payload.apk",
            "adb uninstall com.whatsapp",
            "adb shell su",
            "adb shell rm -rf /data",
            "adb push trojan /system/bin/",
            "adb reboot bootloader",
            "adb shell chmod 777 /data",
            "adb root",
            "adb shell dd if=/dev/zero of=/dev/block/bootdevice",
        ]
        for cmd in dangerous_cmds:
            with self.assertRaises(ValueError, msg=f"Destructive command was not rejected: '{cmd}'"):
                AdbCommandValidator.validate_command(cmd)

    def test_rejected_shell_injection_metacharacters(self):
        injections = [
            "devices; rm -rf /",
            "getprop ro.product.model | sh",
            "devices && su",
            "getprop ro.product.model `reboot`",
            "dumpsys package $PATH",
            "devices\nrm -rf /",
        ]
        for injection in injections:
            with self.assertRaises(ValueError, msg=f"Shell injection not rejected: '{injection}'"):
                AdbCommandValidator.validate_command(injection)


class TestAndroidDeviceInspector(unittest.TestCase):
    """Unit tests for Android device auditing."""

    def test_authorized_device_audit(self):
        bridge = SimulatedAdbBridge(device_authorized=True)
        inspector = AndroidDeviceInspector(bridge)
        report = inspector.audit_device()

        self.assertEqual(report["status"], "SUCCESS")
        self.assertEqual(report["device_info"]["model"], "Pixel 7 Pro (Simulated)")
        self.assertEqual(report["total_packages"], 3)
        self.assertEqual(report["play_store_packages"], 2)
        self.assertEqual(report["sideloaded_packages"], 1)
        self.assertGreater(len(report["security_recommendations"]), 0)

    def test_unauthorized_device_audit(self):
        bridge = SimulatedAdbBridge(device_authorized=False)
        inspector = AndroidDeviceInspector(bridge)
        report = inspector.audit_device()

        self.assertEqual(report["status"], "BLOCKED_UNAUTHORIZED")
        self.assertEqual(report["state"], AdbDeviceState.UNAUTHORIZED.value)
        self.assertIn("authorization failed", report["message"].lower())
        self.assertIn("remediation", report)


class TestAndroidApkAdapter(unittest.TestCase):
    """Unit tests for the registered AndroidApkAdapter."""

    def test_adapter_registration(self):
        adapter = get_adapter("android_apk")
        self.assertIsNotNone(adapter)
        self.assertIsInstance(adapter, AndroidApkAdapter)
        self.assertEqual(adapter.tool_id, "android_apk")

    def test_adapter_installation_check(self):
        adapter = get_adapter("android_apk")
        check = adapter.check_installed()
        self.assertTrue(check["installed"])
        self.assertEqual(check["version"], "1.0.0")

    def test_adapter_execution_with_real_sample(self):
        apk_data = create_test_apk_bytes(
            package_name="com.adapter.test",
            version_code="10",
            version_name="1.0",
        )
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tmp:
            tmp.write(apk_data)
            tmp_path = Path(tmp.name)

        try:
            adapter = get_adapter("android_apk")
            result = adapter.execute(
                argv=["apk-analyze", "--all", str(tmp_path)],
                fixture_files=[str(tmp_path)],
            )
            self.assertEqual(result.exit_code, 0)
            self.assertTrue(result.simulated)
            self.assertIn("com.adapter.test", result.stdout)
            self.assertEqual(result.details["package_name"], "com.adapter.test")
        finally:
            if tmp_path.exists():
                tmp_path.unlink()


class TestAndroidFastApiRoutes(unittest.TestCase):
    """Integration tests for the /api/android endpoints."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="test_android_ws_"))
        self.ws_mgr = SecureWorkspaceManager(self.temp_dir)
        self.app = create_app()
        self.app.state.analysis_workspace = self.ws_mgr
        self.client = TestClient(self.app)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_get_reference_db(self):
        resp = self.client.get("/api/android/reference-db")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("references", data)
        self.assertGreater(data["total_references"], 4)
        pkg_names = [r["package_name"] for r in data["references"]]
        self.assertIn("com.whatsapp", pkg_names)
        self.assertIn("org.thoughtcrime.securesms", pkg_names)

    def test_verify_provenance_official_and_mismatch(self):
        ref = OFFICIAL_APP_REFERENCES["com.whatsapp"]
        # 1. Official match
        resp_off = self.client.post(
            "/api/android/verify-provenance",
            json={
                "package_name": "com.whatsapp",
                "signing_cert_sha256": ref.official_sha256_cert,
                "is_debug_signed": False,
            },
        )
        self.assertEqual(resp_off.status_code, 200)
        self.assertTrue(resp_off.json()["is_authentic_official"])

        # 2. Identity mismatch
        resp_mismatch = self.client.post(
            "/api/android/verify-provenance",
            json={
                "package_name": "com.whatsapp",
                "signing_cert_sha256": "ffff" * 16,
                "is_debug_signed": False,
            },
        )
        self.assertEqual(resp_mismatch.status_code, 200)
        self.assertTrue(resp_mismatch.json()["is_identity_mismatch"])

    def test_device_status_and_audit(self):
        # 1. Authorized device status
        resp_status = self.client.get("/api/android/device/status?simulate_unauthorized=false")
        self.assertEqual(resp_status.status_code, 200)
        self.assertTrue(resp_status.json()["authorized"])

        # 2. Unauthorized device status
        resp_unauth = self.client.get("/api/android/device/status?simulate_unauthorized=true")
        self.assertEqual(resp_unauth.status_code, 200)
        self.assertFalse(resp_unauth.json()["authorized"])

        # 3. Device audit
        resp_audit = self.client.post("/api/android/device/audit", json={"simulate_unauthorized": False})
        self.assertEqual(resp_audit.status_code, 200)
        self.assertEqual(resp_audit.json()["status"], "SUCCESS")

    def test_validate_adb_command_endpoint(self):
        # Valid command
        resp_valid = self.client.post(
            "/api/android/validate-adb-command",
            json={"command": "adb shell pm list packages -3 -f -u"},
        )
        self.assertEqual(resp_valid.status_code, 200)
        self.assertTrue(resp_valid.json()["allowed"])

        # Blocked destructive command
        resp_blocked = self.client.post(
            "/api/android/validate-adb-command",
            json={"command": "adb shell rm -rf /system"},
        )
        self.assertEqual(resp_blocked.status_code, 200)
        self.assertFalse(resp_blocked.json()["allowed"])

    def test_teaching_simplification_endpoint(self):
        resp = self.client.get("/api/android/simplify/apk")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("layers", data)
        self.assertIn("layer1_analogy", data["layers"])
        self.assertIn("layer2_rule", data["layers"])
        self.assertIn("layer3_boundary", data["layers"])

    def test_analyze_sample_endpoint(self):
        apk_data = create_test_apk_bytes(
            package_name="com.quarantine.audit",
            version_code="5",
            version_name="1.5",
            permissions=["android.permission.CAMERA", "android.permission.RECORD_AUDIO"],
        )
        # Ingest directly into workspace
        sample_record = self.ws_mgr.pipeline.ingest_direct_upload(
            filename="sample_audit.apk",
            data=apk_data,
            notes="Testing APK endpoint",
        )
        sample_id = sample_record["id"]

        resp = self.client.post(f"/api/android/analyze-sample/{sample_id}")
        self.assertEqual(resp.status_code, 200)
        analysis_data = resp.json()
        self.assertEqual(analysis_data["package_name"], "com.quarantine.audit")
        self.assertEqual(analysis_data["version_code"], "5")
        self.assertIn("android.permission.CAMERA", analysis_data["permissions"])
        self.assertIn("teaching_context", analysis_data)
        self.assertIsNotNone(analysis_data["teaching_context"]["analogy"])


if __name__ == "__main__":
    unittest.main()

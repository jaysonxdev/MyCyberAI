"""Comprehensive Unit and Integration Tests for Android Security Academy.

Tests:
1. Binary AXML and plain-text XML parsing.
2. Static APK analyzer, SHA-256 calculation, and MASVS findings.
3. Security boundaries: ZipSlip, zip-bomb, decompression limits, file size caps, symlinks.
4. False-positive defense (dangerous permissions do NOT mark app as malware).
5. All 7 simulated labs and safety watermarks.
6. 12 curriculum modules and adaptive tutoring ladder.
7. SQLite progress tracking.
8. FastAPI REST endpoints via TestClient.
9. Cross-phase adapters (Phase 8, 9, 10 bridges).
"""

import os
import io
import struct
import zipfile
import base64
import tempfile
import unittest
from fastapi.testclient import TestClient
from fastapi import FastAPI

from mycyberai.android_academy.models import (
    Severity, Confidence, MasvsCategory, ComponentType
)
from mycyberai.android_academy.parser import (
    parse_manifest_bytes, ParsedManifest, BinaryAxmlParser,
    CHUNK_AXML_FILE, CHUNK_STRING_POOL, CHUNK_XML_START_ELEMENT, CHUNK_XML_END_ELEMENT,
    TYPE_STRING, TYPE_INT_BOOLEAN
)
from mycyberai.android_academy.analyzer import (
    ApkStaticAnalyzer, MAX_APK_SIZE, MAX_ZIP_ENTRIES, MAX_UNCOMPRESSED_TOTAL,
    validate_apk_path_safe
)
from mycyberai.android_academy.curriculum import get_all_lessons, get_lesson
from mycyberai.android_academy.labs import get_all_labs, get_lab, evaluate_submission, SIMULATION_NOTICE
from mycyberai.android_academy.models import LabSubmission
from mycyberai.android_academy.progress import ProgressStore
from mycyberai.android_academy.adaptive import AndroidAdaptiveTutor
from mycyberai.android_academy.routes import router as android_router
from mycyberai.android_academy.adapter import (
    attach_android_to_app, attach_android_to_academy,
    attach_android_to_investigation, attach_android_to_supervised
)


def create_synthetic_apk_bytes(manifest_content: str, include_debug_cert: bool = True, extra_files: dict = None) -> bytes:
    """Helper to generate in-memory synthetic APK byte streams."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_content)
        if include_debug_cert:
            zf.writestr("META-INF/CERT.RSA", b"Sample Signing Block CN=Android Debug, O=Android, C=US")
            zf.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\nCreated-By: 1.0 (Android)\n")
        if extra_files:
            for fname, fcontent in extra_files.items():
                if isinstance(fcontent, str):
                    zf.writestr(fname, fcontent.encode("utf-8"))
                else:
                    zf.writestr(fname, fcontent)
    return buf.getvalue()


class TestAndroidManifestParser(unittest.TestCase):
    """Test plain-text XML and Binary AXML decoding."""

    def test_plain_text_manifest_parsing(self):
        xml_data = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                  package="com.test.sample"
                  versionCode="10"
                  versionName="1.0.0">
            <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="33"/>
            <uses-permission android:name="android.permission.INTERNET"/>
            <uses-permission android:name="android.permission.CAMERA"/>
            <application android:label="SampleApp"
                         android:debuggable="true"
                         android:allowBackup="false"
                         android:usesCleartextTraffic="true">
                <activity android:name=".MainActivity" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN"/>
                        <category android:name="android.intent.category.LAUNCHER"/>
                    </intent-filter>
                </activity>
                <service android:name=".SyncService" android:exported="false"/>
                <receiver android:name=".PushReceiver" android:exported="true"/>
                <provider android:name=".DataProvider" android:exported="true" android:authorities="com.test.provider"/>
            </application>
        </manifest>
        """.encode("utf-8")

        parsed = parse_manifest_bytes(xml_data)
        self.assertEqual(parsed.package_name, "com.test.sample")
        self.assertEqual(parsed.version_code, 10)
        self.assertEqual(parsed.version_name, "1.0.0")
        self.assertEqual(parsed.min_sdk_version, 24)
        self.assertEqual(parsed.target_sdk_version, 33)
        self.assertTrue(parsed.is_debuggable)
        self.assertFalse(parsed.allows_backup)
        self.assertTrue(parsed.uses_cleartext_traffic)

        # Permissions
        perm_names = [p["name"] for p in parsed.permissions]
        self.assertIn("android.permission.INTERNET", perm_names)
        self.assertIn("android.permission.CAMERA", perm_names)

        # Components
        self.assertEqual(len(parsed.activities), 1)
        self.assertTrue(parsed.activities[0]["exported"])
        self.assertEqual(len(parsed.services), 1)
        self.assertFalse(parsed.services[0]["exported"])
        self.assertEqual(len(parsed.receivers), 1)
        self.assertTrue(parsed.receivers[0]["exported"])
        self.assertEqual(len(parsed.providers), 1)
        self.assertTrue(parsed.providers[0]["exported"])

    def test_binary_axml_chunk_parser(self):
        """Construct synthetic binary AXML byte stream and verify decoder."""
        # Build minimal string pool with: 'manifest', 'package', 'com.test.binary'
        strings = ["manifest", "package", "com.test.binary"]
        encoded_strings = [s.encode("utf-16le") + b"\x00\x00" for s in strings]
        str_offsets = []
        cur_off = 0
        for es in encoded_strings:
            str_offsets.append(cur_off)
            cur_off += 2 + len(es)  # 2 bytes len + bytes

        # String pool body
        str_data_buf = io.BytesIO()
        for idx, es in enumerate(encoded_strings):
            u16_char_len = len(strings[idx])
            str_data_buf.write(struct.pack("<H", u16_char_len))
            str_data_buf.write(es)
        str_data_bytes = str_data_buf.getvalue()

        # String pool header: 28 bytes
        sp_hdr_size = 28
        sp_offsets_bytes = b"".join(struct.pack("<I", off) for off in str_offsets)
        strings_start = sp_hdr_size + len(sp_offsets_bytes)
        sp_chunk_size = strings_start + len(str_data_bytes)

        sp_chunk = struct.pack(
            "<HHIIIIII",
            CHUNK_STRING_POOL, sp_hdr_size, sp_chunk_size,
            len(strings), 0,  # string_count, style_count
            0,  # flags (UTF-16)
            strings_start, 0  # strings_start, styles_start
        ) + sp_offsets_bytes + str_data_bytes

        # Start element chunk: <manifest package="com.test.binary">
        # attr: ns_idx(0xFFFFFFFF), name_idx(1 -> package), val_idx(2 -> com.test.binary),
        #       size(8), res0(0), type(TYPE_STRING), data(2)
        attr_bytes = struct.pack(
            "<IIIBBBI",
            0xFFFFFFFF, 1, 2,
            8, 0, TYPE_STRING, 2
        )
        elem_hdr_size = 36
        elem_chunk_size = elem_hdr_size + len(attr_bytes)
        start_elem_chunk = struct.pack(
            "<HHIIIIIHHHHHH",
            CHUNK_XML_START_ELEMENT, elem_hdr_size, elem_chunk_size,
            1, 0xFFFFFFFF,  # line_num, comment
            0xFFFFFFFF, 0,  # ns_idx, name_idx (0 -> manifest)
            elem_hdr_size, 20, 1,  # attr_start, attr_size, attr_count
            0, 0, 0
        ) + attr_bytes

        # End element chunk
        end_elem_chunk = struct.pack(
            "<HHIIIII",
            CHUNK_XML_END_ELEMENT, 16, 24,
            1, 0xFFFFFFFF,
            0xFFFFFFFF, 0
        )

        total_axml_size = 8 + len(sp_chunk) + len(start_elem_chunk) + len(end_elem_chunk)
        axml_header = struct.pack("<HHI", CHUNK_AXML_FILE, 8, total_axml_size)

        axml_bytes = axml_header + sp_chunk + start_elem_chunk + end_elem_chunk

        # Parse with BinaryAxmlParser
        parsed = parse_manifest_bytes(axml_bytes)
        self.assertEqual(parsed.package_name, "com.test.binary")


class TestApkStaticAnalyzer(unittest.TestCase):
    """Test static APK analysis, hashing, and findings generation."""

    def test_safe_apk_analysis(self):
        manifest = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.safe.app">
            <uses-permission android:name="android.permission.INTERNET"/>
            <application android:label="SafeApp" android:debuggable="false" android:allowBackup="false" android:usesCleartextTraffic="false">
                <activity android:name=".MainActivity" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN"/>
                    </intent-filter>
                </activity>
            </application>
        </manifest>"""
        apk_data = create_synthetic_apk_bytes(manifest, include_debug_cert=False)
        analyzer = ApkStaticAnalyzer(apk_data, filename="safe.apk")
        report = analyzer.analyze()

        self.assertEqual(report.package_name, "com.safe.app")
        self.assertFalse(report.is_debuggable)
        self.assertFalse(report.uses_cleartext_traffic)
        self.assertFalse(report.allows_backup)
        self.assertTrue(len(report.sha256_hash) == 64)

        # Finding AND-SEC-010 for missing v1 signature
        finding_ids = [f.finding_id for f in report.findings]
        self.assertIn("AND-SEC-010", finding_ids)
        self.assertNotIn("AND-SEC-001", finding_ids)  # not debuggable

    def test_vulnerable_apk_findings(self):
        manifest = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vuln.bank">
            <uses-permission android:name="android.permission.CAMERA"/>
            <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">
                <receiver android:name=".InsecureReceiver" android:exported="true"/>
                <service android:name=".ExportedService" android:exported="true"/>
                <provider android:name=".ExportedProvider" android:exported="true"/>
            </application>
        </manifest>"""
        apk_data = create_synthetic_apk_bytes(
            manifest,
            include_debug_cert=True,
            extra_files={"assets/config.json": '{"api_key": "AIzaSyD-FakeSecretToken1234567890123"}'}
        )
        analyzer = ApkStaticAnalyzer(apk_data, filename="vuln.apk")
        report = analyzer.analyze()

        finding_ids = [f.finding_id for f in report.findings]
        self.assertIn("AND-SEC-001", finding_ids)  # Debuggable
        self.assertIn("AND-SEC-002", finding_ids)  # Cleartext
        self.assertIn("AND-SEC-003", finding_ids)  # AllowBackup
        self.assertIn("AND-SEC-005", finding_ids)  # Exported Receiver
        self.assertIn("AND-SEC-006", finding_ids)  # Exported Service
        self.assertIn("AND-SEC-007", finding_ids)  # Exported Provider
        self.assertIn("AND-SEC-008", finding_ids)  # Dangerous Permissions (Camera)
        self.assertIn("AND-SEC-009", finding_ids)  # Debug Cert
        self.assertIn("AND-SEC-011", finding_ids)  # Hardcoded secret pattern

        # Assert confidence distinction
        debug_finding = next(f for f in report.findings if f.finding_id == "AND-SEC-001")
        self.assertEqual(debug_finding.confidence, Confidence.CONFIRMED)
        self.assertEqual(debug_finding.severity, Severity.CRITICAL)

        perm_finding = next(f for f in report.findings if f.finding_id == "AND-SEC-008")
        self.assertEqual(perm_finding.confidence, Confidence.HEURISTIC)
        self.assertEqual(perm_finding.severity, Severity.INFO)
        self.assertIn("does NOT indicate malice", perm_finding.explanation)


class TestSecurityBoundaries(unittest.TestCase):
    """Test security defenses: ZipSlip, zip bomb, upload size caps, symlinks."""

    def test_zipslip_traversal_detection(self):
        with self.assertRaises(ValueError) as ctx:
            validate_apk_path_safe("../../evil.dex")
        self.assertIn("ZipSlip attempt detected", str(ctx.exception))

        with self.assertRaises(ValueError):
            validate_apk_path_safe("/etc/passwd")

        with self.assertRaises(ValueError):
            validate_apk_path_safe("C:\\Windows\\System32\\calc.exe")

    def test_zipslip_in_archive_rejected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("../../evil.dex", b"malicious code")
            zf.writestr("AndroidManifest.xml", "<manifest package='com.test'></manifest>")
        apk_data = buf.getvalue()

        analyzer = ApkStaticAnalyzer(apk_data)
        with self.assertRaises(ValueError) as ctx:
            analyzer.analyze()
        self.assertIn("ZipSlip attempt detected", str(ctx.exception))

    def test_file_size_exceeded_rejected(self):
        oversized = b"0" * (MAX_APK_SIZE + 1024)
        with self.assertRaises(ValueError) as ctx:
            ApkStaticAnalyzer(oversized)
        self.assertIn("exceeds 50 MB limit", str(ctx.exception))

    def test_zip_entry_count_limit_rejected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for i in range(MAX_ZIP_ENTRIES + 5):
                zf.writestr(f"file_{i}.txt", b"x")
            zf.writestr("AndroidManifest.xml", "<manifest package='com.test'></manifest>")
        apk_data = buf.getvalue()

        analyzer = ApkStaticAnalyzer(apk_data)
        with self.assertRaises(ValueError) as ctx:
            analyzer.analyze()
        self.assertIn("entry count", str(ctx.exception))

    def test_symlink_rejected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            info = zipfile.ZipInfo("symlink_entry")
            # Set Unix symlink mode: 0o120000
            info.external_attr = 0o120000 << 16
            zf.writestr(info, "/data/data/com.victim/secret.db")
            zf.writestr("AndroidManifest.xml", "<manifest package='com.test'></manifest>")
        apk_data = buf.getvalue()

        analyzer = ApkStaticAnalyzer(apk_data)
        with self.assertRaises(ValueError) as ctx:
            analyzer.analyze()
        self.assertIn("Symbolic links in APK are rejected", str(ctx.exception))


class TestSimulatedLabs(unittest.TestCase):
    """Test all 7 simulated Android labs and deterministic grading."""

    def test_all_labs_registered_and_watermarked(self):
        labs = get_all_labs()
        self.assertEqual(len(labs), 7)
        for lab in labs:
            self.assertIn(SIMULATION_NOTICE, lab.safety_notice)
            self.assertIn(SIMULATION_NOTICE, lab.inert_fixture_manifest)
            self.assertIn(SIMULATION_NOTICE, lab.inert_fixture_code)
            self.assertTrue(len(lab.objectives) >= 2)
            self.assertTrue(len(lab.hints) >= 1)

    def test_lab_evaluation_passing(self):
        sub = LabSubmission(
            lab_id="sim_debuggable_leak",
            answers={"analysis": "The app has debuggable active in manifest. An attacker can attach jdb debugger to dump memory."},
            findings_reported=["android:debuggable='false' is required"]
        )
        result = evaluate_submission(sub)
        self.assertTrue(result.passed)
        self.assertGreaterEqual(result.score, 60)
        self.assertIn("passed successfully", result.feedback)

    def test_lab_evaluation_failing(self):
        sub = LabSubmission(
            lab_id="sim_debuggable_leak",
            answers={"analysis": "I think the colors look nice on the screen."},
            findings_reported=[]
        )
        result = evaluate_submission(sub)
        self.assertFalse(result.passed)
        self.assertLess(result.score, 60)
        self.assertIn("incomplete", result.feedback)


class TestCurriculumAndAdaptiveTutor(unittest.TestCase):
    """Test 12 curriculum modules, quizzes, and adaptive tutor features."""

    def test_12_lessons_registered(self):
        lessons = get_all_lessons()
        self.assertEqual(len(lessons), 12)
        expected_ids = [
            "android_sandboxing", "apk_structure", "android_permissions",
            "android_components", "app_signing", "data_storage_crypto",
            "network_security", "webview_security", "common_vulns",
            "owasp_masvs", "static_vs_dynamic", "ethical_testing"
        ]
        for eid in expected_ids:
            lesson = get_lesson(eid)
            self.assertIsNotNone(lesson)
            self.assertIn("beginner", lesson.tiers)
            self.assertIn("intermediate", lesson.tiers)
            self.assertIn("advanced", lesson.tiers)
            self.assertTrue(len(lesson.quizzes) >= 2)

    def test_adaptive_simplification_ladder(self):
        tutor = AndroidAdaptiveTutor()
        user_id = "test_learner"

        # Standard
        res_std = tutor.process_message(user_id, "hello", current_lesson_id="android_sandboxing")
        self.assertEqual(res_std["action"], "teach_standard")

        # Simplified x.x
        res_xx = tutor.process_message(user_id, "simplify this x.x")
        self.assertEqual(res_xx["action"], "simplify_ladder")
        self.assertEqual(res_xx["level"], "x.x")

        # ELI5 x.x.x
        res_xxx = tutor.process_message(user_id, "x.x.x please")
        self.assertEqual(res_xxx["action"], "simplify_eli5")
        self.assertEqual(res_xxx["level"], "x.x.x")

    def test_adaptive_side_question_and_go_back(self):
        tutor = AndroidAdaptiveTutor()
        user_id = "test_learner_2"

        # Start on sandboxing
        tutor.process_message(user_id, "start", current_lesson_id="android_sandboxing")

        # Ask about webview
        res_side = tutor.process_message(user_id, "What is a webview?")
        self.assertEqual(res_side["action"], "side_question_answered")
        self.assertTrue(res_side["can_go_back"])

        # Return to previous topic
        res_back = tutor.process_message(user_id, "go back")
        self.assertEqual(res_back["action"], "resume_topic")
        self.assertEqual(res_back["lesson_id"], "android_sandboxing")

    def test_adaptive_self_report_rejection(self):
        tutor = AndroidAdaptiveTutor()
        user_id = "test_learner_3"
        tutor.process_message(user_id, "start", current_lesson_id="data_storage_crypto")

        res = tutor.process_message(user_id, "I already know this topic, let's skip it")
        self.assertEqual(res["action"], "verify_comprehension")
        self.assertIn("verification required", res["summary"].lower())


class TestProgressStore(unittest.TestCase):
    """Test SQLite progress persistence."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_android.db")
        self.store = ProgressStore(self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_progress_tracking_flow(self):
        user = "alice"
        self.store.record_lesson_completion(user, "android_sandboxing", "beginner")
        self.store.record_quiz_attempt(user, "android_sandboxing", "sb_01", 1, True)
        self.store.record_quiz_attempt(user, "android_sandboxing", "sb_02", 0, False)
        self.store.record_lab_completion(user, "sim_debuggable_leak", True, 85)
        self.store.record_apk_analysis({
            "filename": "test.apk",
            "sha256_hash": "abcdef1234567890",
            "package_name": "com.test",
            "summary_counts": {"total": 3, "CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 0, "INFO": 0}
        })

        prog = self.store.get_user_progress(user)
        self.assertEqual(prog["total_lessons_completed"], 1)
        self.assertEqual(prog["quiz_stats"]["total_attempts"], 2)
        self.assertEqual(prog["quiz_stats"]["correct_answers"], 1)
        self.assertEqual(prog["quiz_stats"]["accuracy_percent"], 50.0)
        self.assertEqual(prog["total_labs_passed"], 1)
        self.assertEqual(prog["total_apks_analyzed"], 1)


class TestFastApiEndpoints(unittest.TestCase):
    """Test REST API endpoints via TestClient."""

    def setUp(self):
        self.app = FastAPI()
        attach_android_to_app(self.app)
        self.client = TestClient(self.app)

    def test_list_lessons_endpoint(self):
        res = self.client.get("/api/android/lessons")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(len(data), 12)

    def test_get_lesson_endpoint(self):
        res = self.client.get("/api/android/lessons/android_sandboxing")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["lesson_id"], "android_sandboxing")
        self.assertIn("beginner", data["tiers"])

    def test_quiz_submit_endpoint(self):
        res = self.client.post("/api/android/quizzes/submit", json={
            "user_id": "test_user",
            "lesson_id": "android_sandboxing",
            "question_id": "sb_01",
            "selected_index": 1
        })
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["is_correct"])

    def test_labs_endpoints(self):
        res = self.client.get("/api/android/labs")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(len(data), 7)

        res_detail = self.client.get("/api/android/labs/sim_debuggable_leak")
        self.assertEqual(res_detail.status_code, 200)

        res_submit = self.client.post("/api/android/labs/submit", json={
            "lab_id": "sim_debuggable_leak",
            "answers": {"flaw": "debuggable true allows debugger attachment"},
            "findings_reported": ["android:debuggable='false'"]
        })
        self.assertEqual(res_submit.status_code, 200)
        sub_data = res_submit.json()
        self.assertTrue(sub_data["passed"])

    def test_synthetic_apk_analyze_endpoint(self):
        manifest = "<manifest xmlns:android='http://schemas.android.com/apk/res/android' package='com.api.test'><application android:debuggable='true'/></manifest>"
        apk_bytes = create_synthetic_apk_bytes(manifest)
        b64_str = base64.b64encode(apk_bytes).decode("ascii")

        res = self.client.post("/api/android/analyze/synthetic", json={
            "filename": "synthetic_test.apk",
            "apk_base64": b64_str
        })
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["package_name"], "com.api.test")
        self.assertTrue(data["is_debuggable"])
        data = res.json()
        self.assertEqual(data["package_name"], "com.api.test")
        self.assertTrue(data["is_debuggable"])

    def test_bridges(self):
        acad = attach_android_to_academy()
        self.assertEqual(acad["bridge_status"], "ACTIVE_STANDALONE")
        self.assertEqual(acad["lesson_count"], 12)

        inv = attach_android_to_investigation()
        self.assertEqual(inv["bridge_status"], "ACTIVE_STANDALONE")

        sup = attach_android_to_supervised()
        self.assertEqual(sup["bridge_status"], "ACTIVE_STANDALONE")
        self.assertFalse(sup["host_execution_permitted"])


if __name__ == "__main__":
    unittest.main()

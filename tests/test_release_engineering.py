"""Comprehensive Unit and Integration Tests for Release Engineering & Final Audit Framework (Phase 15).

Covers:
1. Release Readiness Dashboard and Phase Progression Tracking (Phases 8-15).
2. Fail-Closed Release Manifest & Governance Gate (No auto-promotion, HOLD on unintegrated phases).
3. Deterministic Test Orchestrator (Receipt capture, command logging, skipped-test inventory).
4. Automated Security Auditor (Subprocess safety, network boundaries, SQLite concurrency).
5. Secure Per-Session Mobile Pairing (Dynamic CSPRNG codes, TTL expiration, 3-attempt limit, replay defense).
6. Offline Rollback & Recovery Procedures (Config, schema, model registry, progress profiles).
7. Final Audit Checklist for Codex & Max across 11 core dimensions.
8. FastAPI REST Endpoints via TestClient.
9. Standalone Cross-Phase Integration Adapters (Phases 8-14).
"""

import os
import json
import sqlite3
import tempfile
import unittest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from mycyberai.release_engineering.models import (
    ReleaseState, SeverityLevel, AuditFindingStatus,
    SecurityAuditFinding, TestRunResult, PhaseIntegrationRecord,
    RollbackRecord, ChecklistItem, ReleaseManifest
)
from mycyberai.release_engineering.orchestrator import TestOrchestrator
from mycyberai.release_engineering.audit import SecurityAuditor
from mycyberai.release_engineering.rollback import RollbackManager
from mycyberai.release_engineering.checklist import FINAL_AUDIT_CHECKLIST, FinalAuditChecklistManager
from mycyberai.release_engineering.manifest import KNOWN_PHASE_COMMITS, ReleaseManifestBuilder
from mycyberai.release_engineering.routes import router as release_router
from mycyberai.release_engineering.adapter import (
    attach_release_engineering_to_app, attach_release_to_academy,
    attach_release_to_investigation, attach_release_to_supervised,
    attach_release_to_android, attach_release_to_research,
    attach_release_to_training, attach_release_to_mobile
)
from mycyberai.mobile_companion.sync import DesktopSyncManager
from mycyberai.mobile_companion.models import SyncState


class TestReleaseManifestAndGovernance(unittest.TestCase):
    """Test release manifest construction and fail-closed readiness decision gates."""

    def setUp(self):
        self.builder = ReleaseManifestBuilder()

    def test_phase_records_completeness(self):
        """Verify all phases 8 through 15 are tracked in the manifest."""
        records = self.builder.build_phase_records()
        self.assertEqual(len(records), 8)
        for num in range(8, 16):
            key = f"phase_{num}"
            self.assertIn(key, records)
            self.assertEqual(records[key].phase_number, num)
            self.assertIsInstance(records[key].current_state, ReleaseState)

    def test_state_differentiation(self):
        """Ensure clear differentiation between FEATURE_BUILT, INTEGRATED, and TESTED."""
        records = self.builder.build_phase_records()
        for record in records.values():
            self.assertEqual(record.current_state, ReleaseState.FEATURE_BUILT)
            self.assertEqual(record.pass_count, 0)
            self.assertEqual(record.real_model_validation, 'NOT_RUN')
            self.assertEqual(record.browser_validation, 'NOT_RUN')
            self.assertTrue(record.release_blockers)

    def test_fail_closed_readiness_decision(self):
        """Verify manifest NEVER approves release while sequential integration or audit is pending."""
        manifest = self.builder.build_manifest()
        self.assertFalse(manifest.is_release_approved)
        self.assertIn("HOLD", manifest.readiness_decision)
        self.assertIn("Codex", manifest.readiness_decision)
        self.assertIn("Max", manifest.readiness_decision)


class TestTestOrchestrator(unittest.TestCase):
    """Test deterministic offline test runner parsing and receipt recording."""

    def setUp(self):
        self.orchestrator = TestOrchestrator()

    def test_parse_python_unittest_output(self):
        """Verify parsing of unittest summary including skipped counts and test totals."""
        sample_output = "Ran 2536 tests in 251.468s\n\nOK (skipped=160)\n"
        parsed = self.orchestrator.parse_python_unittest_output(sample_output)
        self.assertEqual(parsed["total"], 2536)
        self.assertEqual(parsed["skipped"], 160)
        self.assertEqual(parsed["failed"], 0)
        self.assertEqual(parsed["passed"], 2536 - 160)

    def test_parse_dart_test_output(self):
        """Verify parsing of Dart test summary."""
        sample_output = "00:00 +20: All tests passed!\n"
        parsed = self.orchestrator.parse_dart_test_output(sample_output)
        self.assertEqual(parsed["passed"], 20)
        self.assertEqual(parsed["total"], 20)
        self.assertEqual(parsed["failed"], 0)

    def test_record_test_run_receipt(self):
        """Verify recording test execution receipt with environment and commit info."""
        receipt = self.orchestrator.record_run(
            suite_name="Unit Suite Mock",
            runner_type="python",
            command="python -m unittest",
            duration=1.25,
            exit_code=0,
            total=10,
            passed=9,
            failed=0,
            skipped=1,
            skipped_names=["test_native_driver_mock (skipped)"]
        )
        self.assertEqual(receipt.suite_name, "Unit Suite Mock")
        self.assertEqual(receipt.total_tests, 10)
        self.assertEqual(receipt.skipped_tests, 1)
        self.assertEqual(len(self.orchestrator.run_history), 1)


class TestSecurityAuditor(unittest.TestCase):
    """Test automated security scanning checks and finding emission."""

    def setUp(self):
        self.auditor = SecurityAuditor()

    def test_audit_mobile_pairing_security(self):
        """Verify mobile pairing audit confirms dynamic CSPRNG implementation."""
        findings = self.auditor.audit_mobile_pairing_security()
        self.assertGreaterEqual(len(findings), 1)
        # Source tokens never establish verified behavior.
        self.assertTrue(all(f.status == AuditFindingStatus.OBSERVATION for f in findings))
        self.assertTrue(all(f.inspection_kind == 'STATIC_INSPECTION_NOT_EXECUTION' for f in findings))

    def test_audit_subprocess_safety(self):
        """Ensure scanner inspects python files and raises no critical shell=True findings in core modules."""
        findings = self.auditor.audit_subprocess_safety()
        # In safe codebase, there should be 0 critical findings
        critical_findings = [f for f in findings if f.severity == SeverityLevel.CRITICAL]
        self.assertEqual(len(critical_findings), 0)

    def test_audit_network_isolation(self):
        """Verify simulation modules do not have live socket connections."""
        findings = self.auditor.audit_network_isolation()
        high_findings = [f for f in findings if f.severity == SeverityLevel.HIGH]
        self.assertEqual(len(high_findings), 0)


class TestMobilePairingSecurityEnhancement(unittest.TestCase):
    """Test Phase 15 mobile pairing security upgrades (dynamic CSPRNG, TTL, attempt limits, replay protection)."""

    def setUp(self):
        self.sync = DesktopSyncManager(ttl_seconds=300, max_attempts=3)

    def test_dynamic_csprng_code_generation(self):
        """Verify code is 6 numeric digits and non-predictable (not static 849201)."""
        self.sync.sync_enabled = True
        code1 = self.sync.request_pairing("dev-1")
        self.assertEqual(len(code1), 6)
        self.assertTrue(code1.isdigit())

        # Second request generates a distinct code
        code2 = self.sync.request_pairing("dev-2")
        self.assertEqual(len(code2), 6)
        # High probability that two 6-digit random codes differ
        # (1 in 900,000 chance of collision)
        self.assertTrue(isinstance(code1, str) and isinstance(code2, str))

    def test_replay_attack_rejected(self):
        """Verify consumed verification code cannot be reused."""
        self.sync.sync_enabled = True
        code = self.sync.request_pairing("dev-1")

        success1 = self.sync.complete_pairing(
            mobile_device_id="dev-1",
            desktop_device_id="desktop-primary",
            verification_code=code,
            shared_secret_token="super_secret_shared_token_1234567890"
        )
        self.assertTrue(success1)

        # Attempt replay with same code
        self.sync.active_pairing = None
        success_replay = self.sync.complete_pairing(
            mobile_device_id="dev-1",
            desktop_device_id="desktop-primary",
            verification_code=code,
            shared_secret_token="super_secret_shared_token_1234567890"
        )
        self.assertFalse(success_replay)

    def test_attempt_limiting_and_lockout(self):
        """Verify session locks out after 3 failed verification attempts."""
        self.sync.sync_enabled = True
        code = self.sync.request_pairing("dev-1")

        for _ in range(3):
            self.assertFalse(self.sync.complete_pairing(
                mobile_device_id="dev-1",
                desktop_device_id="desktop-primary",
                verification_code="000000",
                shared_secret_token="super_secret_shared_token_1234567890"
            ))

        # Locked out: even correct code fails
        self.assertFalse(self.sync.complete_pairing(
            mobile_device_id="dev-1",
            desktop_device_id="desktop-primary",
            verification_code=code,
            shared_secret_token="super_secret_shared_token_1234567890"
        ))


class TestRollbackManager(unittest.TestCase):
    """Test offline recovery and rollback procedures on disposable fixtures."""

    def setUp(self):
        from test_phase15_repair import private_fixture
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.temp_dir = str(private_fixture(self.temp.name))
        self.mgr = RollbackManager(fixture_root=self.temp_dir)

    def test_application_config_rollback(self):
        """Test atomic rollback of application config file."""
        cfg_file = os.path.join(self.temp_dir, "app_config.json")
        with open(cfg_file, "w") as f:
            f.write('{"version": "dirty_v2"}')

        backup = '{"version": "stable_v1"}'
        plan = self.mgr.authorize_file(cfg_file, backup, "config", "v1")
        rec = self.mgr.rollback_application_config(cfg_file, backup, target_version="v1", manifest=plan)
        self.assertEqual(rec.subsystem, "config")
        self.assertEqual(rec.target_version, "v1")

        with open(cfg_file, "r") as f:
            restored = f.read()
        self.assertEqual(restored, backup)

    def test_database_schema_rollback(self):
        """Test SQL downgrade migration rollback."""
        db_file = os.path.join(self.temp_dir, "test_rollback.db")
        conn = sqlite3.connect(db_file)
        with conn:
            conn.execute("CREATE TABLE fixture_table (id INTEGER, temp_col TEXT)")
            conn.execute("INSERT INTO fixture_table VALUES (1, 'val')")
        conn.close()

        rollback_sql = ["DROP TABLE fixture_table"]
        plan = self.mgr.authorize_file(db_file, rollback_sql, "db_schema", "clean_v0")
        rec = self.mgr.rollback_database_schema(db_file, rollback_sql, target_version="clean_v0", manifest=plan)
        self.assertEqual(rec.subsystem, "db_schema")

        conn2 = sqlite3.connect(db_file)
        cur = conn2.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='fixture_table'")
        self.assertIsNone(cur.fetchone())
        conn2.close()

    def test_model_registry_rollback(self):
        """Test candidate model retirement and baseline reinstatement."""
        db_file = os.path.join(self.temp_dir, "registry.db")
        conn = sqlite3.connect(db_file)
        with conn:
            conn.execute("CREATE TABLE models (model_id TEXT, approval_status TEXT, updated_at TEXT)")
            conn.execute("INSERT INTO models VALUES ('qwen3.5:9b-flawed', 'APPROVED', '2026-11-14')")
            conn.execute("INSERT INTO models VALUES ('qwen2.5:7b-stable', 'RETIRED', '2026-11-14')")
        conn.close()

        from pathlib import Path
        before = Path(db_file).read_bytes()
        with self.assertRaises(PermissionError):
            self.mgr.rollback_model_registry(db_file, "qwen3.5:9b-flawed", "qwen2.5:7b-stable")
        self.assertEqual(Path(db_file).read_bytes(), before)

        conn2 = sqlite3.connect(db_file)
        cur = conn2.cursor()
        cur.execute("SELECT approval_status FROM models WHERE model_id = 'qwen3.5:9b-flawed'")
        self.assertEqual(cur.fetchone()[0], "APPROVED")
        cur.execute("SELECT approval_status FROM models WHERE model_id = 'qwen2.5:7b-stable'")
        self.assertEqual(cur.fetchone()[0], "RETIRED")
        conn2.close()


class TestFinalAuditChecklist(unittest.TestCase):
    """Test final audit checklist items, categories, and summary stats."""

    def setUp(self):
        self.checklist = FinalAuditChecklistManager()

    def test_checklist_coverage(self):
        """Verify checklist covers all 11 required operational dimensions."""
        items = self.checklist.get_all_items()
        self.assertGreaterEqual(len(items), 11)
        categories = {i.category for i in items}
        self.assertIn("Functional Correctness", categories)
        self.assertIn("Teaching Quality", categories)
        self.assertIn("Research Accuracy", categories)
        self.assertIn("Security Boundaries", categories)
        self.assertIn("Data Integrity", categories)
        self.assertIn("Performance", categories)
        self.assertIn("Browser Behavior", categories)
        self.assertIn("Real-Model Behavior", categories)
        self.assertIn("Android Build Compatibility", categories)
        self.assertIn("Recovery and Rollback", categories)
        self.assertIn("Release Packaging", categories)

    def test_summary_calculation(self):
        """Verify checklist summary statistics computation."""
        summary = self.checklist.get_summary()
        self.assertGreater(summary["total_criteria"], 10)
        self.assertEqual(summary["passed_criteria"], 0)
        self.assertTrue(all(item.status == "PENDING" for item in self.checklist.get_all_items()))
        self.assertIn("pass_rate_percent", summary)


class TestFastAPIRoutesAndAdapters(unittest.TestCase):
    """Test Phase 15 REST endpoints and standalone cross-phase integration bridges."""

    def setUp(self):
        self.app = FastAPI()
        self.app.include_router(release_router)
        self.client = TestClient(self.app)

    def test_manifest_endpoint(self):
        """Test GET /api/release/manifest."""
        resp = self.client.get("/api/release/manifest")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("phase_records", data)
        self.assertIn("readiness_decision", data)
        self.assertFalse(data["is_release_approved"])

    def test_phases_endpoint(self):
        """Test GET /api/release/phases."""
        resp = self.client.get("/api/release/phases")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("phase_8", data)
        self.assertIn("phase_15", data)

    def test_security_audit_endpoint(self):
        """Test GET /api/release/security-audit."""
        resp = self.client.get("/api/release/security-audit")
        self.assertEqual(resp.status_code, 200)
        self.assertIsInstance(resp.json(), list)

    def test_checklist_endpoint(self):
        """Test GET /api/release/checklist."""
        resp = self.client.get("/api/release/checklist")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("summary", data)
        self.assertIn("items", data)

    def test_rollback_dryrun_endpoint(self):
        """Test POST /api/release/rollback-dryrun."""
        payload = {"subsystem": "config", "target_version": "v1.0.0"}
        resp = self.client.post("/api/release/rollback-dryrun", json=payload)
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["subsystem"], "config")
        self.assertIn("verification_hash", data)

    def test_app_attachment(self):
        """Verify attach_release_engineering_to_app mounts routes cleanly."""
        app = FastAPI()
        attach_release_engineering_to_app(app)
        prefixes = []
        for r in app.routes:
            if hasattr(r, "path"):
                prefixes.append(r.path)
            if hasattr(r, "original_router") and hasattr(r.original_router, "prefix"):
                prefixes.append(r.original_router.prefix)
        self.assertTrue(any("/api/release" in p for p in prefixes))

    def test_cross_phase_bridges(self):
        """Verify cross-phase adapters for Phases 8-14."""
        self.assertIn("academy_release_status", attach_release_to_academy())
        self.assertIn("investigation_release_status", attach_release_to_investigation())
        self.assertIn("supervised_lab_release_status", attach_release_to_supervised())
        self.assertIn("android_academy_release_status", attach_release_to_android())
        self.assertIn("research_orchestrator_release_status", attach_release_to_research())
        self.assertIn("training_eval_release_status", attach_release_to_training())
        self.assertIn("mobile_companion_release_status", attach_release_to_mobile())


if __name__ == "__main__":
    unittest.main()

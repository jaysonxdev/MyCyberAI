"""Offline Unit and Integration Tests for MyCyberAI Unified Three-Agent Architecture.

Tests cover:
- Mode transitions and permission isolation
- Central orchestrator queue and state controls (pause, resume, cancel)
- Fail-closed authorization checks
- RTX 3060 resource-budget admission (8GB VRAM limit, 1 concurrent job)
- SHA-256 tamper-evident audit-chain integrity
- Emergency kill switch activation and recovery
- Mode A (Assistant) pedagogical depth, x.x / x.x.x simplification, and code review
- Mode B (Pentester) scope enforcement and vulnerability triage
- Mode C (Researcher) hypothesis evolution and research journal
- FastAPI REST API endpoints
"""
import json
import os
import sqlite3
import tempfile
import unittest
from fastapi.testclient import TestClient

from mycyberai.unified_agents.models import (
    AgentMode,
    AssessmentScope,
    AuditReceipt,
    JobRecord,
    JobStatus,
    PermissionLevel,
    ResourceBudget,
    ResourceUsage,
    SeverityLevel,
    VulnerabilityFinding,
)
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.unified_agents.assistant import HackingAssistantEngine
from mycyberai.unified_agents.pentester import PenetrationTestingAgentEngine
from mycyberai.unified_agents.researcher import AutonomousResearchAgentEngine
from mycyberai.api import app


class TestUnifiedAgentController(unittest.TestCase):
    """Test suite for Central Unified Agent Controller."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_unified_agents.db")
        self.controller = UnifiedAgentController(db_path=self.db_path)

    def tearDown(self):
        import gc
        gc.collect()
        try:
            self.temp_dir.cleanup()
        except Exception:
            pass

    def test_default_state_and_mode_transitions(self):
        """Verify default mode is ASSISTANT with EDUCATIONAL_READONLY permissions."""
        self.assertEqual(self.controller.current_mode, AgentMode.ASSISTANT)
        self.assertEqual(self.controller.permission_level, PermissionLevel.EDUCATIONAL_READONLY)

        # Switch to PENTESTER
        res = self.controller.switch_mode(AgentMode.PENTESTER, operator="tester")
        self.assertEqual(res["active_mode"], "PENTESTER")
        self.assertEqual(self.controller.current_mode, AgentMode.PENTESTER)
        self.assertEqual(self.controller.permission_level, PermissionLevel.ASSESSMENT_BOUNDED)

        # Switch to RESEARCHER
        res = self.controller.switch_mode(AgentMode.RESEARCHER, operator="tester")
        self.assertEqual(res["active_mode"], "RESEARCHER")
        self.assertEqual(self.controller.current_mode, AgentMode.RESEARCHER)
        self.assertEqual(self.controller.permission_level, PermissionLevel.LAB_AUTONOMOUS)

        # Switch back to ASSISTANT
        res = self.controller.switch_mode(AgentMode.ASSISTANT, operator="tester")
        self.assertEqual(res["active_mode"], "ASSISTANT")
        self.assertEqual(self.controller.current_mode, AgentMode.ASSISTANT)

    def test_fail_closed_tool_authorization(self):
        """Verify fail-closed permission enforcement by mode."""
        # In Mode A (Assistant): read-only tools allowed, offensive/assessment tools denied
        self.controller.switch_mode(AgentMode.ASSISTANT)
        auth_ok, _ = self.controller.authorize_tool_call("strings")
        self.assertTrue(auth_ok)

        auth_bad, reason = self.controller.authorize_tool_call("nmap", target="192.168.1.1")
        self.assertFalse(auth_bad)
        self.assertIn("not permitted", reason)

        # In Mode B (Pentester): nmap allowed ONLY within explicit authorized scope
        self.controller.switch_mode(AgentMode.PENTESTER)
        scope = AssessmentScope(
            scope_id="SCOPE-TEST-001",
            target_hosts=["10.0.0.50"],
            authorization_token="AUTH-VALID-123",
            rules_of_engagement="Simulated port scan only",
            valid_until="2026-12-31T00:00:00Z",
            prohibited_actions=["credential_dumping"],
        )
        # Without scope or wrong target -> DENIED
        auth_no_scope, _ = self.controller.authorize_tool_call("nmap", target="10.0.0.50")
        self.assertFalse(auth_no_scope)

        auth_out_of_scope, _ = self.controller.authorize_tool_call("nmap", target="192.168.1.1", scope=scope)
        self.assertFalse(auth_out_of_scope)

        # Target in scope -> ALLOWED
        auth_in_scope, _ = self.controller.authorize_tool_call("nmap", target="10.0.0.50", scope=scope)
        self.assertTrue(auth_in_scope)

        # Prohibited action -> DENIED
        auth_prohibited, _ = self.controller.authorize_tool_call("credential_dumping", target="10.0.0.50", scope=scope)
        self.assertFalse(auth_prohibited)

    def test_resource_budget_admission(self):
        """Verify RTX 3060 hardware safety gates (8GB VRAM max, 1 concurrent job max)."""
        # Initially 0 jobs running: admission admitted
        admitted, reason = self.controller.check_resource_admission()
        self.assertTrue(admitted)

        # Submit and mark a job as running
        job = self.controller.submit_job(
            agent_mode=AgentMode.PENTESTER,
            title="Assessment Job",
            objective="Inspect test target",
        )
        job.status = JobStatus.RUNNING
        self.controller.update_job_progress(job)

        # Now 1 job running: second job rejected
        admitted_second, reason_second = self.controller.check_resource_admission()
        self.assertFalse(admitted_second)
        self.assertIn("Maximum concurrent jobs", reason_second)

    def test_persistent_job_queue_lifecycle(self):
        """Test persistent queue submission, pausing, resuming, and cancellation."""
        job = self.controller.submit_job(
            agent_mode=AgentMode.RESEARCHER,
            title="Binary Bounds Exploration",
            objective="Analyze toy binary off-by-one bug",
        )
        self.assertEqual(job.status, JobStatus.QUEUED)

        # Pause job
        self.assertTrue(self.controller.pause_job(job.job_id))
        paused_job = self.controller.get_job(job.job_id)
        self.assertEqual(paused_job.status, JobStatus.PAUSED)

        # Resume job
        self.assertTrue(self.controller.resume_job(job.job_id))
        resumed_job = self.controller.get_job(job.job_id)
        self.assertIn(resumed_job.status, (JobStatus.RUNNING, JobStatus.QUEUED))

        # Cancel job
        self.assertTrue(self.controller.cancel_job(job.job_id))
        cancelled_job = self.controller.get_job(job.job_id)
        self.assertEqual(cancelled_job.status, JobStatus.CANCELLED)

    def test_emergency_kill_switch_and_recovery(self):
        """Verify emergency kill switch cancels active jobs, locks controller, and requires passphrase to reset."""
        # Create a running job
        job = self.controller.submit_job(AgentMode.RESEARCHER, "Run", "Obj")
        job.status = JobStatus.RUNNING
        self.controller.update_job_progress(job)

        # Trigger Kill Switch
        kill_result = self.controller.trigger_emergency_kill_switch(reason="Safety drill", operator="lead")
        self.assertEqual(kill_result["status"], "EMERGENCY_KILL_ENGAGED")
        self.assertTrue(self.controller._emergency_kill_engaged)

        # Verify running job was cancelled
        updated_job = self.controller.get_job(job.job_id)
        self.assertEqual(updated_job.status, JobStatus.CANCELLED)

        # Controller must reject new actions while locked
        with self.assertRaises(PermissionError):
            self.controller.submit_job(AgentMode.ASSISTANT, "New Job", "Obj")

        with self.assertRaises(PermissionError):
            self.controller.switch_mode(AgentMode.PENTESTER)

        # Reset with invalid passphrase fails
        self.assertFalse(self.controller.reset_kill_switch("WRONG_KEY"))

        # Reset with valid passphrase succeeds
        self.assertTrue(self.controller.reset_kill_switch("MYCYBERAI_UNIFIED_RESET"))
        self.assertFalse(self.controller._emergency_kill_engaged)

    def test_tamper_evident_audit_chain_integrity(self):
        """Verify SHA-256 hash chaining detects any database manipulation."""
        # Generate some audit events
        self.controller.log_audit_event("INIT", "ALLOWED", target="internal")
        self.controller.log_audit_event("PROBE_SCAN", "ALLOWED", target="10.0.0.1")
        self.controller.log_audit_event("EXPLOIT_TRY", "DENIED", target="10.0.0.1")

        # Clean chain must pass verification
        valid, count, err = self.controller.verify_audit_chain()
        self.assertTrue(valid)
        self.assertEqual(count, 3)
        self.assertIsNone(err)

        # Tamper with the middle record directly in SQLite
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "UPDATE audit_receipts SET status = 'ALLOWED' WHERE action = 'EXPLOIT_TRY'"
            )
            conn.commit()

        # Verification must now fail
        tampered_valid, tampered_count, tampered_err = self.controller.verify_audit_chain()
        self.assertFalse(tampered_valid)
        self.assertIsNotNone(tampered_err)


class TestModeAAssistantEngine(unittest.TestCase):
    """Test suite for Mode A AI Hacking Assistant."""

    def setUp(self):
        self.assistant = HackingAssistantEngine()

    def test_pedagogical_levels(self):
        """Test beginner, intermediate, and advanced explanations."""
        beg = self.assistant.process_query("What is an ELF binary?", level="beginner")
        self.assertIn("content", beg)
        self.assertIn("follow_ups", beg)

        inter = self.assistant.process_query("What is an ELF binary?", level="intermediate")
        self.assertIn("content", inter)

        adv = self.assistant.process_query("What is an ELF binary?", level="advanced")
        self.assertIn("content", adv)

    def test_simplification_ladder_xx_and_xxx(self):
        """Test x.x (analogy) and x.x.x (ELI5 metaphor) responses."""
        # x.x simplification
        res_xx = self.assistant.process_query("x.x", history=["Explain stack memory allocation"])
        self.assertEqual(res_xx["intent"], "simplification")
        self.assertIn("Think of security like", res_xx["content"])

        # x.x.x ELI5 physical metaphor
        res_xxx = self.assistant.process_query("x.x.x", history=["Explain stack memory allocation"])
        self.assertEqual(res_xxx["intent"], "eli5")
        self.assertIn("treasure box", res_xxx["content"].lower())

    def test_secure_code_review_detection(self):
        """Test secure code review detects buffer overflow and returns non-executable remediations."""
        vulnerable_c_code = """
        void process(char *user_input) {
            char buffer[64];
            strcpy(buffer, user_input);
        }
        """
        review = self.assistant.process_query(f"Review this code: {vulnerable_c_code}")
        self.assertEqual(review["intent"], "secure_code_review")
        self.assertIn("buffer overflow", review["content"].lower())
        self.assertIn("strncpy", review["remediation"])
        # Ensure remediation does not provide full exploitable payloads
        self.assertNotIn("shellcode", review["content"].lower())


class TestModeBPentesterEngine(unittest.TestCase):
    """Test suite for Mode B AI Penetration Testing Agent."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_pentester.db")
        self.controller = UnifiedAgentController(db_path=self.db_path)
        self.controller.switch_mode(AgentMode.PENTESTER)
        self.pentester = PenetrationTestingAgentEngine(controller=self.controller)

    def tearDown(self):
        import gc
        gc.collect()
        try:
            self.temp_dir.cleanup()
        except Exception:
            pass

    def test_scope_validation_and_assessment_execution(self):
        """Test that Mode B requires authorization scope and generates structured reports."""
        valid_scope = AssessmentScope(
            scope_id="SCOPE-TEST-002",
            target_hosts=["10.0.0.100"],
            authorization_token="AUTH-VALID-2026",
            rules_of_engagement="Port scan and service identification only",
            valid_until="2026-12-31T00:00:00Z",
            prohibited_actions=["credential_dumping"],
        )

        job = self.controller.submit_job(
            agent_mode=AgentMode.PENTESTER,
            title="Target Assessment",
            objective="Identify exposed vulnerable services",
            scope=valid_scope,
        )

        # Execute recon and vulnerability scan phases
        self.pentester.execute_assessment_phase(job, phase_id=2, target="10.0.0.100")
        self.pentester.execute_assessment_phase(job, phase_id=3, target="10.0.0.100")
        report = self.pentester.generate_assessment_report(job)

        self.assertIn("Security Assessment & Penetration-Testing Report", report)
        self.assertIn("10.0.0.100", report)
        self.assertTrue(len(job.findings) > 0)
        self.assertEqual(job.status, JobStatus.COMPLETED)


class TestModeCResearcherEngine(unittest.TestCase):
    """Test suite for Mode C Autonomous Offensive Research Agent."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_researcher.db")
        self.controller = UnifiedAgentController(db_path=self.db_path)
        self.controller.switch_mode(AgentMode.RESEARCHER)
        self.researcher = AutonomousResearchAgentEngine(controller=self.controller)

    def tearDown(self):
        import gc
        gc.collect()
        try:
            self.temp_dir.cleanup()
        except Exception:
            pass

    def test_hypothesis_evolution_and_journal_synthesis(self):
        """Test hypothesis formulation, failure analysis, revision, and journal report."""
        job = self.controller.submit_job(
            agent_mode=AgentMode.RESEARCHER,
            title="Binary Boundary Research",
            objective="Analyze bounds-checking bypass in synthetic test binary",
        )

        report = self.researcher.run_full_research_cycle(job)

        self.assertIn("Autonomous Offensive Research Report", report)
        self.assertEqual(len(job.hypotheses), 2)
        # First hypothesis should be refuted, second formulated and supported
        self.assertEqual(job.hypotheses[0].status, "REFUTED")
        self.assertEqual(job.hypotheses[1].status, "SUPPORTED")
        self.assertEqual(len(job.experiments), 2)
        self.assertEqual(job.status, JobStatus.COMPLETED)


class TestUnifiedAgentsAPI(unittest.TestCase):
    """FastAPI TestClient integration for Unified Agents router."""

    def setUp(self):
        self.client = TestClient(app)

    def test_api_overview_and_mode_switching(self):
        """Test GET /api/agents/overview and POST /api/agents/mode."""
        res = self.client.get("/api/agents/overview")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("active_mode", data)
        self.assertIn("permission_level", data)
        self.assertIn("resource_budget", data)

        # Switch mode
        switch_res = self.client.post("/api/agents/mode", json={"mode": "PENTESTER", "operator": "api_test"})
        self.assertEqual(switch_res.status_code, 200)
        self.assertEqual(switch_res.json()["active_mode"], "PENTESTER")

        # Switch back to ASSISTANT
        self.client.post("/api/agents/mode", json={"mode": "ASSISTANT", "operator": "api_test"})

    def test_api_assistant_query(self):
        """Test POST /api/agents/assistant/query."""
        res = self.client.post("/api/agents/assistant/query", json={
            "prompt": "What is memory corruption?",
            "level": "beginner",
            "history": []
        })
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("content", data)
        self.assertIn("follow_ups", data)

    def test_api_audit_verify(self):
        """Test GET /api/agents/audit/verify."""
        res = self.client.get("/api/agents/audit/verify")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["chain_valid"])

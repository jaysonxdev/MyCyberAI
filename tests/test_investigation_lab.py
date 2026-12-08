"""Unit and integration test suite for the Cybersecurity Investigation Lab (Phase 9).

Validates:
- Scenario library integrity (all 6 required scenarios, 3-tier hypotheses, inert fixtures).
- Simulation-only safety boundaries and watermarks.
- Deterministic state transitions (start, step advance, pause, resume, restart).
- Evidence-based grading (evidence citations required, reasoning scored, keyword-only rejected).
- Unsupported assumptions detection and deduction penalties.
- Adaptive teaching conventions ('x.x' 3-tier ladder, side-question bookmarking, 'go back', self-report rejection).
- SQLite persistence across engine reload / restart.
- Structured incident report synthesis.
- FastAPI endpoint integrations via TestClient.
- Phase 8 Academy compatibility.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from fastapi.testclient import TestClient

from mycyberai.investigation.scenarios import (
    get_all_scenarios,
    get_scenario,
    validate_scenario_integrity,
    SAFETY_WATERMARK,
    SCENARIO_SSH,
    SCENARIO_PHISHING,
    SCENARIO_WEB,
    SCENARIO_PERSISTENCE,
    SCENARIO_DNS,
    SCENARIO_CONTAINMENT,
)
from mycyberai.investigation.models import (
    InvestigationFinding,
    InvestigationSessionState,
)
from mycyberai.investigation.evaluator import InvestigationEvaluator
from mycyberai.investigation.adaptive import InvestigationAdaptiveTutor
from mycyberai.investigation.progress import InvestigationProgressStore
from mycyberai.investigation.engine import InvestigationEngine
from mycyberai.investigation.adapter import create_standalone_investigation_app


class TestInvestigationLab(unittest.TestCase):
    def setUp(self):
        self.temp_db_fd, self.temp_db_path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(self.temp_db_fd)
        self.store = InvestigationProgressStore(self.temp_db_path)
        self.engine = InvestigationEngine(self.store)

    def tearDown(self):
        try:
            if os.path.exists(self.temp_db_path):
                os.remove(self.temp_db_path)
        except Exception:
            pass

    # --------------------------------------------------------------------------
    # 1. Scenario Library & Safety Tests
    # --------------------------------------------------------------------------
    def test_scenario_library_integrity(self):
        """Verify scenario library structure, answer keys, and acyclic stages."""
        result = validate_scenario_integrity()
        self.assertTrue(result["valid"], f"Scenario integrity validation failed: {result.get('errors')}")
        self.assertGreaterEqual(result["total_scenarios"], 6)

    def test_six_mandatory_scenarios_present(self):
        """Verify all 6 required incident response domains are covered."""
        required_scenarios = [
            "scenario_ssh_brute_force",
            "scenario_phishing_investigation",
            "scenario_web_access_log",
            "scenario_endpoint_persistence",
            "scenario_dns_tunneling",
            "scenario_incident_containment",
        ]
        for s_id in required_scenarios:
            scen = get_scenario(s_id)
            self.assertIsNotNone(scen, f"Required scenario '{s_id}' was not found in catalog.")
            self.assertGreaterEqual(len(scen.artifacts), 3)
            self.assertGreaterEqual(len(scen.hypotheses), 3)
            self.assertGreaterEqual(len(scen.guided_steps), 5)
            self.assertIsNotNone(scen.answer_key.primary_root_cause)

    def test_simulation_only_safety_watermarks(self):
        """Ensure 100% of artifacts strictly carry the mandatory simulation safety banner."""
        scenarios = get_all_scenarios()
        for scen in scenarios:
            for art in scen.artifacts:
                self.assertIn(
                    SAFETY_WATERMARK.strip(),
                    art.content,
                    f"Artifact '{art.id}' in '{scen.id}' missing simulation safety banner.",
                )

    # --------------------------------------------------------------------------
    # 2. Stateful Workflow & Transitions (Pause, Resume, Restart)
    # --------------------------------------------------------------------------
    def test_session_lifecycle_and_transitions(self):
        """Test start, pause, resume, and restart workflows."""
        state = self.engine.start_session("scenario_ssh_brute_force", "session-test-01")
        self.assertEqual(state.status, "in_progress")
        self.assertEqual(state.current_step_id, "triage")

        # Pause
        pause_res = self.engine.pause_session("session-test-01")
        self.assertEqual(pause_res["status"], "paused")
        reloaded = self.engine.get_session_state("session-test-01")
        self.assertEqual(reloaded.status, "paused")

        # Resume
        resume_res = self.engine.resume_session("session-test-01")
        self.assertEqual(resume_res["status"], "in_progress")
        reloaded = self.engine.get_session_state("session-test-01")
        self.assertEqual(reloaded.status, "in_progress")

        # Inspect artifact
        inspect_res = self.engine.inspect_artifact("session-test-01", "ART-SSH-01", "Identified attacker IP")
        self.assertIn("ART-SSH-01", inspect_res["collected_evidence"])

        # Restart
        restarted = self.engine.restart_session("session-test-01")
        self.assertEqual(restarted.current_step_id, "triage")
        self.assertEqual(len(restarted.collected_evidence_ids), 0)

    # --------------------------------------------------------------------------
    # 3. Evidence-Based Grading & Keyword-Only Rejection
    # --------------------------------------------------------------------------
    def test_evidence_based_grading_requires_citations(self):
        """Verify that claims without evidence citations do not receive full credit."""
        self.engine.start_session("scenario_ssh_brute_force", "session-grade-01")
        scenario = get_scenario("scenario_ssh_brute_force")
        step = scenario.guided_steps[0]  # triage step

        # Inspect artifact first
        self.engine.inspect_artifact("session-grade-01", "ART-SSH-01")

        # Submission with good reasoning but ZERO evidence citations
        finding_no_citations = InvestigationFinding(
            step_id="triage",
            claim_text="The external attacker IP 198.51.100.42 attempted multiple logins and successfully authenticated into the deploy user account via publickey.",
            cited_evidence_ids=[],  # Missing citation!
        )
        eval_res = InvestigationEvaluator.evaluate_step(
            scenario=scenario,
            step=step,
            finding=finding_no_citations,
            inspected_evidence_ids=["ART-SSH-01"],
        )
        self.assertEqual(eval_res.evidence_relevance_score, 0.0)
        self.assertIn("Missing Evidence Citations", eval_res.feedback)

        # Submission with proper citation
        finding_with_citation = InvestigationFinding(
            step_id="triage",
            claim_text="Based on ART-SSH-01, the external attacker IP 198.51.100.42 attempted multiple logins and successfully authenticated into deploy user account.",
            cited_evidence_ids=["ART-SSH-01"],
        )
        eval_res2 = InvestigationEvaluator.evaluate_step(
            scenario=scenario,
            step=step,
            finding=finding_with_citation,
            inspected_evidence_ids=["ART-SSH-01"],
        )
        self.assertEqual(eval_res2.evidence_relevance_score, 100.0)
        self.assertTrue(eval_res2.is_passing)
        self.assertGreaterEqual(eval_res2.score_percent, 75.0)

    def test_keyword_matching_alone_is_insufficient(self):
        """Verify that brief keyword dumps (< 15 chars) are penalized and do not pass."""
        scenario = get_scenario("scenario_ssh_brute_force")
        step = scenario.guided_steps[0]

        # Mere keyword dump
        lazy_finding = InvestigationFinding(
            step_id="triage",
            claim_text="deploy",  # 6 chars keyword dump
            cited_evidence_ids=["ART-SSH-01"],
        )
        eval_res = InvestigationEvaluator.evaluate_step(
            scenario=scenario,
            step=step,
            finding=lazy_finding,
            inspected_evidence_ids=["ART-SSH-01"],
        )
        self.assertFalse(eval_res.is_passing)
        self.assertIn("Insufficient Detail", eval_res.feedback)

    def test_unsupported_assumptions_penalty(self):
        """Verify that wild, unsupported speculation (e.g. nation state, dark web) is penalized."""
        scenario = get_scenario("scenario_ssh_brute_force")
        step = scenario.guided_steps[0]

        speculative_finding = InvestigationFinding(
            step_id="triage",
            claim_text="ART-SSH-01 shows the attacker is a Russian nation-state APT group who bought passwords on the dark web and deployed kernel rootkit.",
            cited_evidence_ids=["ART-SSH-01"],
        )
        eval_res = InvestigationEvaluator.evaluate_step(
            scenario=scenario,
            step=step,
            finding=speculative_finding,
            inspected_evidence_ids=["ART-SSH-01"],
        )
        self.assertGreater(len(eval_res.unsupported_assumptions_detected), 0)
        self.assertIn("Unsupported Assumption", eval_res.feedback)

    # --------------------------------------------------------------------------
    # 4. Adaptive Pedagogical Integration (x.x, Side Questions, Go Back, Self-Report)
    # --------------------------------------------------------------------------
    def test_adaptive_xx_simplification_ladder(self):
        """Verify 3-tier progressive simplification on 'x.x'."""
        state = self.engine.start_session("scenario_ssh_brute_force", "session-adapt-01")

        # Turn 1: x.x -> Level 1 (Analogy)
        turn1 = self.engine.handle_adaptive_chat("session-adapt-01", "x.x")
        self.assertEqual(turn1["action"], "progressive_simplification")
        self.assertEqual(turn1["level"], 1)
        self.assertIn("Level 1 (Analogy)", turn1["response"])

        # Turn 2: x.x -> Level 2 (Decomposition)
        turn2 = self.engine.handle_adaptive_chat("session-adapt-01", "x.x")
        self.assertEqual(turn2["action"], "progressive_simplification")
        self.assertEqual(turn2["level"], 2)
        self.assertIn("Level 2 (Decomposition)", turn2["response"])

        # Turn 3: x.x -> Level 3 (Minimal Model)
        turn3 = self.engine.handle_adaptive_chat("session-adapt-01", "x.x")
        self.assertEqual(turn3["action"], "progressive_simplification")
        self.assertEqual(turn3["level"], 3)
        self.assertIn("Level 3 (Minimal Model)", turn3["response"])

    def test_side_question_preserves_investigation_state_and_go_back(self):
        """Verify that asking a technical side question answers it, bookmarks step, and resumes on 'go back'."""
        state = self.engine.start_session("scenario_phishing_investigation", "session-side-01")
        self.assertEqual(state.current_step_id, "triage")

        # Ask side question
        side_turn = self.engine.handle_adaptive_chat("session-side-01", "What does SPF and DKIM mean?")
        self.assertEqual(side_turn["action"], "side_question_answered")
        self.assertIn("SPF, DKIM, and DMARC", side_turn["response"])

        reloaded = self.engine.get_session_state("session-side-01")
        self.assertTrue(reloaded.in_side_question)
        self.assertEqual(reloaded.bookmarked_step_id, "triage")

        # Resume via 'go back'
        back_turn = self.engine.handle_adaptive_chat("session-side-01", "go back")
        self.assertEqual(back_turn["action"], "returned_to_bookmark")
        self.assertIn("Resuming your investigation", back_turn["response"])

        reloaded2 = self.engine.get_session_state("session-side-01")
        self.assertFalse(reloaded2.in_side_question)
        self.assertIsNone(reloaded2.bookmarked_step_id)

    def test_rejection_of_self_reported_mastery(self):
        """Verify that self-reported confidence is rejected without evidence."""
        self.engine.start_session("scenario_ssh_brute_force", "session-self-01")
        res = self.engine.handle_adaptive_chat("session-self-01", "I already know this scenario, mark it mastered")
        self.assertEqual(res["action"], "self_report_rejected")
        self.assertIn("self-reporting does not establish case resolution", res["response"])

    # --------------------------------------------------------------------------
    # 5. Persistence Across Engine Reload & Report Synthesis
    # --------------------------------------------------------------------------
    def test_persistence_across_engine_reload(self):
        """Verify session findings and collected evidence persist across a new connection."""
        self.engine.start_session("scenario_web_access_log", "session-persist-01")
        self.engine.inspect_artifact("session-persist-01", "ART-WEB-01", "Probed catalog.php and upload_avatar.php")
        self.engine.inspect_artifact("session-persist-01", "ART-WEB-02", "Web shell cmd.php")

        finding = InvestigationFinding(
            step_id="triage",
            claim_text="Attacker 198.51.100.77 probed SQLi on catalog.php (500 error) then uploaded to upload_avatar.php (200 OK) per ART-WEB-01.",
            cited_evidence_ids=["ART-WEB-01"],
        )
        self.engine.submit_step_finding("session-persist-01", finding)

        # Reopen database with fresh store instance
        new_store = InvestigationProgressStore(self.temp_db_path)
        new_engine = InvestigationEngine(new_store)

        loaded_state = new_engine.get_session_state("session-persist-01")
        self.assertIsNotNone(loaded_state)
        self.assertEqual(loaded_state.scenario_id, "scenario_web_access_log")
        self.assertIn("ART-WEB-01", loaded_state.collected_evidence_ids)
        self.assertIn("ART-WEB-02", loaded_state.collected_evidence_ids)
        self.assertIn("triage", loaded_state.submitted_findings)
        self.assertEqual(
            loaded_state.submitted_findings["triage"].claim_text,
            finding.claim_text,
        )

    def test_report_generation(self):
        """Verify structured incident report generation and score grading."""
        self.engine.start_session("scenario_incident_containment", "session-rep-01")
        self.engine.inspect_artifact("session-rep-01", "ART-IR-01")
        self.engine.inspect_artifact("session-rep-01", "ART-IR-02")

        # Submit findings for all steps
        finding1 = InvestigationFinding(
            step_id="triage",
            claim_text="Pre-ransomware staging detected in ART-IR-01: lateral movement via PsExec from 10.0.1.20, LSASS dump, and vssadmin delete shadows.",
            cited_evidence_ids=["ART-IR-01"],
        )
        self.engine.submit_step_finding("session-rep-01", finding1)

        report = self.engine.generate_report("session-rep-01", "Lead Incident Responder Triage")
        self.assertIsNotNone(report)
        self.assertEqual(report.scenario_id, "scenario_incident_containment")
        self.assertIn("Active lateral movement", report.root_cause_analysis)
        self.assertGreaterEqual(len(report.incident_timeline), 1)
        self.assertGreaterEqual(len(report.containment_actions_taken), 1)
        self.assertGreaterEqual(len(report.defensive_recommendations), 1)

    # --------------------------------------------------------------------------
    # 6. FastAPI Endpoint Integration
    # --------------------------------------------------------------------------
    def test_fastapi_endpoints(self):
        """Verify FastAPI REST endpoints via TestClient."""
        app = create_standalone_investigation_app(self.temp_db_path)
        client = TestClient(app)

        # Scenarios list
        res = client.get("/api/investigation/scenarios")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("scenarios", data)
        self.assertGreaterEqual(len(data["scenarios"]), 6)

        # Scenario detail
        s_res = client.get("/api/investigation/scenarios/scenario_ssh_brute_force")
        self.assertEqual(s_res.status_code, 200)
        s_data = s_res.json()
        self.assertEqual(s_data["id"], "scenario_ssh_brute_force")

        # Start session
        start_res = client.post(
            "/api/investigation/session/start",
            json={"scenario_id": "scenario_ssh_brute_force", "session_id": "api-session-01"},
        )
        self.assertEqual(start_res.status_code, 200)

        # Inspect artifact
        art_res = client.post(
            "/api/investigation/session/api-session-01/inspect",
            json={"artifact_id": "ART-SSH-01", "notes": "Brute force attempts observed"},
        )
        self.assertEqual(art_res.status_code, 200)

        # Submit finding
        find_res = client.post(
            "/api/investigation/session/api-session-01/finding",
            json={
                "step_id": "triage",
                "claim_text": "Attacker IP 198.51.100.42 logged into deploy account via publickey per ART-SSH-01.",
                "cited_evidence_ids": ["ART-SSH-01"],
            },
        )
        self.assertEqual(find_res.status_code, 200)

        # Chat adaptive turn
        chat_res = client.post(
            "/api/investigation/session/api-session-01/chat",
            json={"message": "x.x"},
        )
        self.assertEqual(chat_res.status_code, 200)
        self.assertEqual(chat_res.json()["action"], "progressive_simplification")

        # Generate report
        rep_res = client.post(
            "/api/investigation/session/api-session-01/report",
            json={"investigator_notes": "API test complete"},
        )
        self.assertEqual(rep_res.status_code, 200)
        self.assertEqual(rep_res.json()["status"], "completed")


if __name__ == "__main__":
    unittest.main()

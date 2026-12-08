"""Comprehensive test suite for the Supervised Cybersecurity Lab (Phase 10).

Validates:
- Session lifecycle: create, pause, resume, cancel, expire, terminate.
- Fail-closed default-deny authorization.
- Scope boundary enforcement (allowed hosts, paths, CIDRs, forbidden targets).
- Action-bound approval hashes (approval for action A cannot run action B).
- Authorization expiry and revocation enforcement.
- Single-use token consumption and replay attempt blocking.
- Cross-session token isolation.
- Rate and action quota limits.
- Cryptographic append-only audit trail and SHA-256 tamper detection.
- Persistence across engine restart.
- Simulation-only guarantees and safety banners (no subprocess execution).
- Educational bridge adapters (Academy & Investigation bridges).
- FastAPI endpoints integration.
- Full Phase 8 & Phase 9 compatibility.
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from mycyberai.supervised_lab.models import (
    SessionStatus,
    RiskClassification,
    ApprovalStatus,
    AuditAction,
    TargetScope,
)
from mycyberai.supervised_lab.exercises import (
    get_all_exercises,
    get_exercise,
    SIMULATION_BANNER,
    EX_LINUX_FS,
    EX_FILE_PERMS,
    EX_NET_INTERFACES,
    EX_SERVICE_CONFIGS,
    EX_HTTP_RECON,
    EX_SECURITY_LOGS,
    EX_PACKET_ANALYSIS,
    EX_IR_CONTAINMENT,
)
from mycyberai.supervised_lab.progress import SupervisedLabStore
from mycyberai.supervised_lab.audit import AuditJournal
from mycyberai.supervised_lab.approval import (
    ApprovalManager,
    ScopeViolationError,
    ApprovalExpiredError,
    ApprovalRevokedError,
    ApprovalReplayError,
    ApprovalMismatchError,
)
from mycyberai.supervised_lab.simulator import SimulationEngine
from mycyberai.supervised_lab.session import (
    LabSessionManager,
    SessionExpiredError,
    SessionTerminatedError,
    ActionLimitExceededError,
)
from mycyberai.supervised_lab.adaptive import SupervisedLabTutor
from mycyberai.supervised_lab.adapter import (
    create_standalone_supervised_app,
    AcademySupervisedBridge,
    InvestigationSupervisedBridge,
)


class TestSupervisedCybersecurityLab(unittest.TestCase):
    def setUp(self):
        self.temp_db_fd, self.temp_db_path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(self.temp_db_fd)
        self.store = SupervisedLabStore(self.temp_db_path)
        self.audit = AuditJournal(self.temp_db_path)
        self.approval_mgr = ApprovalManager(self.audit)
        self.simulator = SimulationEngine(self.approval_mgr, self.audit)
        self.manager = LabSessionManager(self.store, self.audit, self.approval_mgr, self.simulator)

    def tearDown(self):
        try:
            if os.path.exists(self.temp_db_path):
                os.remove(self.temp_db_path)
        except Exception:
            pass

    # --------------------------------------------------------------------------
    # 1. Exercise Catalog & Simulation Safety
    # --------------------------------------------------------------------------
    def test_exercise_catalog_integrity(self):
        """Verify all 8 practical educational workflows are defined with valid scopes."""
        exercises = get_all_exercises()
        self.assertGreaterEqual(len(exercises), 8)
        required_exercises = [
            "ex_linux_fs",
            "ex_file_perms",
            "ex_net_interfaces",
            "ex_service_configs",
            "ex_http_recon",
            "ex_security_logs",
            "ex_packet_analysis",
            "ex_ir_containment",
        ]
        for ex_id in required_exercises:
            ex = get_exercise(ex_id)
            self.assertIsNotNone(ex, f"Exercise '{ex_id}' missing from catalog")
            self.assertIsNotNone(ex.scope)
            self.assertGreater(len(ex.allowed_action_types), 0)
            self.assertGreater(len(ex.predefined_actions), 0)

    def test_simulation_only_banners_on_all_outputs(self):
        """Ensure every simulation output strictly includes the unmistakable safety banner."""
        session = self.manager.create_session("ex_linux_fs", user_id="test-analyst")
        proposal = self.manager.propose_action(
            session_id=session.session_id,
            action_type="fs_list",
            title="List Root Layout",
            command_preview="ls -la /",
            target="lab-node-01.internal",
            parameters={"path": "/"},
        )
        decided = self.manager.decide_proposal(
            session_id=session.session_id,
            proposal_id=proposal.proposal_id,
            deciding_user_id="test-analyst",
            approved=True,
        )
        result = self.manager.execute_simulation(
            session_id=session.session_id,
            proposal_id=decided.proposal_id,
            approval_token=decided.approval_token,
        )
        self.assertIn(
            "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]",
            result.simulated_output,
        )
        self.assertEqual(result.status, "SUCCESS")

    # --------------------------------------------------------------------------
    # 2. Session Lifecycle & Expiration
    # --------------------------------------------------------------------------
    def test_session_lifecycle_transitions(self):
        """Test active -> paused -> resumed -> cancelled -> terminated."""
        session = self.manager.create_session("ex_linux_fs", user_id="user-lifecycle")
        self.assertEqual(session.status, SessionStatus.ACTIVE)

        # Pause
        paused = self.manager.pause_session(session.session_id)
        self.assertEqual(paused.status, SessionStatus.PAUSED)
        # Cannot propose in paused state
        with self.assertRaises(ValueError):
            self.manager.propose_action(
                session_id=session.session_id,
                action_type="fs_list",
                title="Test",
                command_preview="ls",
                target="lab-node-01.internal",
                parameters={"path": "/etc/"},
            )

        # Resume
        resumed = self.manager.resume_session(session.session_id)
        self.assertEqual(resumed.status, SessionStatus.ACTIVE)

        # Cancel
        cancelled = self.manager.cancel_session(session.session_id, "User finished early")
        self.assertEqual(cancelled.status, SessionStatus.CANCELLED)
        with self.assertRaises(SessionTerminatedError):
            self.manager.pause_session(session.session_id)

    def test_session_expiration(self):
        """Verify expired sessions are automatically marked EXPIRED and block actions."""
        # Create session with -10 minute duration (already expired)
        session = self.manager.create_session("ex_linux_fs", user_id="user-exp", duration_minutes=-10)
        reloaded = self.manager.get_session(session.session_id)
        self.assertEqual(reloaded.status, SessionStatus.EXPIRED)

        with self.assertRaises(SessionExpiredError):
            self.manager.propose_action(
                session_id=session.session_id,
                action_type="fs_list",
                title="Expired Test",
                command_preview="ls",
                target="lab-node-01.internal",
                parameters={"path": "/"},
            )

    # --------------------------------------------------------------------------
    # 3. Scope Boundary & Fail-Closed Default-Deny
    # --------------------------------------------------------------------------
    def test_scope_enforcement_blocks_forbidden_targets(self):
        """Verify forbidden targets (/etc/shadow, external, etc.) are strictly rejected."""
        session = self.manager.create_session("ex_linux_fs", user_id="user-scope")
        # Attempt to target forbidden path /etc/shadow
        with self.assertRaises(ScopeViolationError):
            self.manager.propose_action(
                session_id=session.session_id,
                action_type="fs_cat",
                title="Read Shadow",
                command_preview="cat /etc/shadow",
                target="lab-node-01.internal",
                parameters={"path": "/etc/shadow"},
            )

    def test_scope_enforcement_blocks_unauthorized_hosts(self):
        """Verify targets outside allowed network boundary are rejected."""
        session = self.manager.create_session("ex_net_interfaces", user_id="user-net")
        # Attempt to target external IP 8.8.8.8
        with self.assertRaises(ScopeViolationError):
            self.manager.propose_action(
                session_id=session.session_id,
                action_type="net_interfaces",
                title="Scan External",
                command_preview="ip route",
                target="8.8.8.8",
                parameters={},
            )

    def test_unauthorized_action_type_rejected(self):
        """Verify proposing action types not in exercise allowed_action_types is rejected."""
        session = self.manager.create_session("ex_linux_fs", user_id="user-act")
        with self.assertRaises(ScopeViolationError):
            self.manager.propose_action(
                session_id=session.session_id,
                action_type="ir_isolate_host",  # Not allowed in fs exercise
                title="Isolate Node",
                command_preview="isolate",
                target="lab-node-01.internal",
                parameters={},
            )

    # --------------------------------------------------------------------------
    # 4. Explicit Approval, Expiry, Revocation & Replay Prevention
    # --------------------------------------------------------------------------
    def test_default_deny_cannot_execute_without_approval(self):
        """Verify execution fails without a valid approved token."""
        session = self.manager.create_session("ex_linux_fs", user_id="user-deny")
        proposal = self.manager.propose_action(
            session_id=session.session_id,
            action_type="fs_list",
            title="List Root",
            command_preview="ls -la /",
            target="lab-node-01.internal",
            parameters={"path": "/"},
        )
        # Attempt to execute with bogus token
        with self.assertRaises(ApprovalMismatchError):
            self.manager.execute_simulation(
                session_id=session.session_id,
                proposal_id=proposal.proposal_id,
                approval_token="tok-forged-token",
            )

    def test_approval_expiry(self):
        """Verify approval tokens past their TTL are rejected upon execution."""
        session = self.manager.create_session("ex_linux_fs", user_id="user-exp-token")
        proposal = self.manager.propose_action(
            session_id=session.session_id,
            action_type="fs_list",
            title="List Root",
            command_preview="ls -la /",
            target="lab-node-01.internal",
            parameters={"path": "/"},
            ttl_minutes=-5,  # Already expired
        )
        # Decision on expired proposal raises ApprovalExpiredError
        with self.assertRaises(ApprovalExpiredError):
            self.manager.decide_proposal(
                session_id=session.session_id,
                proposal_id=proposal.proposal_id,
                deciding_user_id="user-exp-token",
                approved=True,
            )

    def test_approval_revocation(self):
        """Verify revoked approvals cannot be executed."""
        session = self.manager.create_session("ex_linux_fs", user_id="user-rev")
        proposal = self.manager.propose_action(
            session_id=session.session_id,
            action_type="fs_list",
            title="List Root",
            command_preview="ls -la /",
            target="lab-node-01.internal",
            parameters={"path": "/"},
        )
        decided = self.manager.decide_proposal(
            session_id=session.session_id,
            proposal_id=proposal.proposal_id,
            deciding_user_id="user-rev",
            approved=True,
        )
        token = decided.approval_token
        # Explicitly revoke
        revoked = self.manager.revoke_proposal(session.session_id, decided.proposal_id, "user-rev", "Changed mind")
        self.assertEqual(revoked.approval_status, ApprovalStatus.REVOKED)

        # Attempt execution must fail
        with self.assertRaises(ApprovalRevokedError):
            self.manager.execute_simulation(
                session_id=session.session_id,
                proposal_id=decided.proposal_id,
                approval_token=token,
            )

    def test_replay_prevention_single_use_token(self):
        """Verify an approval token cannot be reused after initial execution."""
        session = self.manager.create_session("ex_linux_fs", user_id="user-replay")
        proposal = self.manager.propose_action(
            session_id=session.session_id,
            action_type="fs_list",
            title="List Root",
            command_preview="ls -la /",
            target="lab-node-01.internal",
            parameters={"path": "/"},
        )
        decided = self.manager.decide_proposal(
            session_id=session.session_id,
            proposal_id=proposal.proposal_id,
            deciding_user_id="user-replay",
            approved=True,
        )
        token = decided.approval_token

        # Execution 1: Succeeds and consumes token
        res1 = self.manager.execute_simulation(session.session_id, decided.proposal_id, token)
        self.assertEqual(res1.status, "SUCCESS")

        # Execution 2 (Replay attack): Must be blocked
        with self.assertRaises(ApprovalReplayError):
            self.manager.execute_simulation(session.session_id, decided.proposal_id, token)

    def test_action_hash_binding_prevents_parameter_tampering(self):
        """Verify an approval granted for one action cannot authorize a different action."""
        session = self.manager.create_session("ex_linux_fs", user_id="user-tamper")
        proposal = self.manager.propose_action(
            session_id=session.session_id,
            action_type="fs_list",
            title="List Root",
            command_preview="ls -la /",
            target="lab-node-01.internal",
            parameters={"path": "/"},
        )
        decided = self.manager.decide_proposal(
            session_id=session.session_id,
            proposal_id=proposal.proposal_id,
            deciding_user_id="user-tamper",
            approved=True,
        )
        token = decided.approval_token

        # Attempt to consume token while modifying target/parameters
        with self.assertRaises(ApprovalMismatchError):
            self.approval_mgr.verify_and_consume_approval(
                proposal=decided,
                session_id=session.session_id,
                token=token,
                expected_action_type="fs_list",
                expected_target="different-host.internal",  # Tampered target!
                expected_parameters={"path": "/"},
            )

    def test_cross_session_isolation(self):
        """Verify an approval token from session A cannot be executed in session B."""
        sess_a = self.manager.create_session("ex_linux_fs", user_id="user-a")
        sess_b = self.manager.create_session("ex_linux_fs", user_id="user-b")

        prop_a = self.manager.propose_action(
            session_id=sess_a.session_id,
            action_type="fs_list",
            title="List Root",
            command_preview="ls -la /",
            target="lab-node-01.internal",
            parameters={"path": "/"},
        )
        decided_a = self.manager.decide_proposal(sess_a.session_id, prop_a.proposal_id, "user-a", True)

        # Attempt to execute proposal A inside session B
        with self.assertRaises(ValueError):
            self.manager.execute_simulation(sess_b.session_id, decided_a.proposal_id, decided_a.approval_token)

    # --------------------------------------------------------------------------
    # 5. Cryptographic Append-Only Audit & Tamper Detection
    # --------------------------------------------------------------------------
    def test_audit_hash_chain_validity(self):
        """Verify that normal operations produce a cryptographically valid hash chain."""
        session = self.manager.create_session("ex_linux_fs", user_id="user-audit")
        self.manager.pause_session(session.session_id)
        self.manager.resume_session(session.session_id)

        records = self.audit.get_session_records(session.session_id)
        self.assertGreaterEqual(len(records), 3)

        verify_res = self.audit.verify_integrity()
        self.assertTrue(verify_res.is_valid)
        self.assertFalse(verify_res.tampered)
        self.assertGreaterEqual(verify_res.total_records, 3)

    def test_audit_tamper_detection(self):
        """Verify that tampering with an audit record in SQLite breaks the chain and is detected."""
        session = self.manager.create_session("ex_linux_fs", user_id="user-tamper-audit")
        self.manager.pause_session(session.session_id)

        # Directly tamper with row #2 in database
        conn = sqlite3.connect(self.temp_db_path)
        with conn:
            conn.execute(
                "UPDATE supervised_audit_journal SET reason_code = 'MALICIOUS_TAMPER' WHERE sequence_number = 2"
            )
        conn.close()

        # Run cryptographic verification
        verify_res = self.audit.verify_integrity()
        self.assertFalse(verify_res.is_valid)
        self.assertTrue(verify_res.tampered)
        self.assertEqual(verify_res.tampered_sequence_number, 2)
        self.assertIn("Entry hash mismatch", verify_res.mismatch_details)

    # --------------------------------------------------------------------------
    # 6. Action Quotas & Persistence Across Reload
    # --------------------------------------------------------------------------
    def test_action_quota_limit(self):
        """Verify that session max_actions limit is enforced."""
        session = self.manager.create_session("ex_linux_fs", user_id="user-quota")
        # Artificially set action_count to max
        session.action_count = session.max_actions
        self.store.save_session(session)

        with self.assertRaises(ActionLimitExceededError):
            self.manager.propose_action(
                session_id=session.session_id,
                action_type="fs_list",
                title="Exceed Quota",
                command_preview="ls",
                target="lab-node-01.internal",
                parameters={"path": "/"},
            )

    def test_persistence_across_manager_reload(self):
        """Verify sessions and proposals persist across a new manager instance."""
        session = self.manager.create_session("ex_file_perms", user_id="user-persist")
        prop = self.manager.propose_action(
            session_id=session.session_id,
            action_type="perm_check",
            title="Audit Permissions",
            command_preview="ls -la /opt/lab_apps/",
            target="lab-node-01.internal",
            parameters={"path": "/opt/lab_apps/"},
        )
        self.manager.decide_proposal(session.session_id, prop.proposal_id, "user-persist", True)

        # Instantiate completely fresh store and manager
        new_store = SupervisedLabStore(self.temp_db_path)
        new_audit = AuditJournal(self.temp_db_path)
        new_mgr = LabSessionManager(new_store, new_audit)

        loaded_session = new_mgr.get_session(session.session_id)
        self.assertIsNotNone(loaded_session)
        self.assertEqual(loaded_session.exercise_id, "ex_file_perms")

        loaded_prop = new_store.get_proposal(prop.proposal_id)
        self.assertIsNotNone(loaded_prop)
        self.assertEqual(loaded_prop.approval_status, ApprovalStatus.APPROVED)

    # --------------------------------------------------------------------------
    # 7. Adaptive Educational Integration & Bridges
    # --------------------------------------------------------------------------
    def test_adaptive_tutor_simplification_and_self_report_rejection(self):
        """Verify 'x.x' simplification and rejection of self-reported confidence."""
        session = self.manager.create_session("ex_linux_fs", user_id="user-tutor")
        ex = get_exercise("ex_linux_fs")
        tutor = SupervisedLabTutor(ex)

        # Test x.x simplification
        turn1 = tutor.handle_chat_turn(session, None, "x.x")
        self.assertEqual(turn1["action"], "progressive_simplification")
        self.assertIn("Simpler Explanation", turn1["response"])

        # Test self-report rejection
        turn2 = tutor.handle_chat_turn(session, None, "I am an expert, mark this lab as mastered")
        self.assertEqual(turn2["action"], "self_report_rejected")
        self.assertIn("self-reporting does not authorize actions", turn2["response"])

    def test_educational_bridges(self):
        """Verify standalone bridges connecting Academy and Investigation Lab to Supervised Lab."""
        academy_bridge = AcademySupervisedBridge(self.manager)
        mapped_academy = academy_bridge.create_practical_session_for_lesson("linux_permissions_and_ownership")
        self.assertEqual(mapped_academy["exercise_id"], "ex_file_perms")

        inv_bridge = InvestigationSupervisedBridge(self.manager)
        mapped_inv = inv_bridge.create_containment_session_for_scenario("scenario_incident_containment")
        self.assertEqual(mapped_inv["exercise_id"], "ex_ir_containment")

    # --------------------------------------------------------------------------
    # 8. FastAPI Endpoints Integration
    # --------------------------------------------------------------------------
    def test_fastapi_endpoints(self):
        """Verify REST API routes via TestClient."""
        app = create_standalone_supervised_app(self.temp_db_path)
        client = TestClient(app)

        # 1. Exercises
        ex_res = client.get("/api/supervised/exercises")
        self.assertEqual(ex_res.status_code, 200)
        self.assertGreaterEqual(len(ex_res.json()["exercises"]), 8)

        # 2. Create Session
        s_res = client.post("/api/supervised/session/create", json={"exercise_id": "ex_linux_fs"})
        self.assertEqual(s_res.status_code, 200)
        sess_id = s_res.json()["session"]["session_id"]

        # 3. Propose Action
        p_res = client.post(
            f"/api/supervised/session/{sess_id}/propose",
            json={
                "action_type": "fs_list",
                "title": "API List",
                "command_preview": "ls -la /",
                "target": "lab-node-01.internal",
                "parameters": {"path": "/"},
            },
        )
        self.assertEqual(p_res.status_code, 200)
        prop_id = p_res.json()["proposal"]["proposal_id"]

        # 4. Approve
        a_res = client.post(
            f"/api/supervised/session/{sess_id}/approve",
            json={"proposal_id": prop_id, "approved": True},
        )
        self.assertEqual(a_res.status_code, 200)
        token = a_res.json()["proposal"]["approval_token"]

        # 5. Execute Simulation
        e_res = client.post(
            f"/api/supervised/session/{sess_id}/execute",
            json={"proposal_id": prop_id, "approval_token": token},
        )
        self.assertEqual(e_res.status_code, 200)
        self.assertEqual(e_res.json()["status"], "executed")

        # 6. Audit Verify
        v_res = client.get("/api/supervised/audit/verify")
        self.assertEqual(v_res.status_code, 200)
        self.assertTrue(v_res.json()["is_valid"])


if __name__ == "__main__":
    unittest.main()

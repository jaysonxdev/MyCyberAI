"""Security and boundary verification tests for LiveDemonstrationWorker and LivePolicyValidator."""
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from mycyberai.approvals import ApprovalManager
from mycyberai.live_demo_worker import (
    ConfinementAttestor,
    ConfinementProof,
    LiveDemonstrationWorker,
    LiveEmergencyStopError,
    LiveExecutionError,
    LiveExecutionPlan,
    LiveIsolationError,
    LiveIsolationGate,
    LivePolicyError,
    LivePolicyValidator,
)


class TestLiveDemonstrationWorker(unittest.TestCase):
    def setUp(self):
        self.clock_val = 1000.0
        self.secret_key = b"super-secure-live-worker-test-key-32b!"
        self.validator = LivePolicyValidator()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "test_approvals.sqlite3")
        self.approval_mgr = ApprovalManager(
            self.db_path,
            secret_key="approval-test-secret-key-32b-min!",
            clock=lambda: self.clock_val,
        )
        # Configure worker with permissive isolation gate for offline test harness
        self.isolation_gate = LiveIsolationGate(require_confinement=False)
        self.worker = LiveDemonstrationWorker(
            approval_manager=self.approval_mgr,
            secret_key=self.secret_key,
            clock=lambda: self.clock_val,
            isolation_gate=self.isolation_gate,
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def _sample_plan(self, **overrides) -> LiveExecutionPlan:
        kwargs = {
            "plan_id": "live-plan-001",
            "experiment_id": "file_inspection",
            "binary": "file",
            "argv": ["file", "sample.bin"],
            "target_ip": "127.0.0.1",
            "target_port": None,
            "timeout_seconds": 3.0,
            "fixture_files": {"sample.bin": b"\x7fELF\x02\x01\x01\x00"},
            "expected_cleanup": ["sample.bin"],
        }
        kwargs.update(overrides)
        return LiveExecutionPlan(**kwargs)

    def test_plan_hash_determinism(self):
        plan1 = self._sample_plan()
        plan2 = self._sample_plan()
        self.assertEqual(plan1.compute_hash(), plan2.compute_hash())

        # Modify plan and check hash change
        plan_modified = self._sample_plan(timeout_seconds=4.0)
        self.assertNotEqual(plan1.compute_hash(), plan_modified.compute_hash())

    def test_policy_validator_loopback_enforcement(self):
        # 127.0.0.1 and ::1 are valid loopback
        plan_v4 = self._sample_plan(target_ip="127.0.0.1")
        self.assertTrue(self.validator.validate_plan(plan_v4))

        plan_v6 = self._sample_plan(target_ip="::1", argv=["file", "sample.bin"])
        self.assertTrue(self.validator.validate_plan(plan_v6))

        # External LAN or WAN addresses fail closed
        with self.assertRaises(LivePolicyError):
            self.validator.validate_plan(self._sample_plan(target_ip="192.168.1.100"))

        with self.assertRaises(LivePolicyError):
            self.validator.validate_plan(self._sample_plan(target_ip="8.8.8.8"))

        with self.assertRaises(LivePolicyError):
            self.validator.validate_plan(self._sample_plan(target_ip="not-an-ip"))

    def test_policy_validator_binary_allowlist(self):
        for allowed in ("readelf", "strings", "file"):
            plan = self._sample_plan(binary=allowed, argv=[allowed, "sample.bin"])
            self.assertTrue(self.validator.validate_plan(plan))

        plan_nmap = self._sample_plan(binary="nmap", argv=["nmap", "127.0.0.1"])
        self.assertTrue(self.validator.validate_plan(plan_nmap))

        for forbidden in ("bash", "sh", "curl", "wget", "rm", "nc", "python"):
            with self.assertRaises(LivePolicyError):
                self.validator.validate_plan(self._sample_plan(binary=forbidden, argv=[forbidden]))

    def test_policy_validator_shell_injection_rejection(self):
        forbidden_args = [
            "sample.bin; rm -rf /",
            "sample.bin | cat",
            "sample.bin && whoami",
            "`id`",
            "$(id)",
            "sample.bin > output.txt",
            "sample.bin < input.txt",
        ]
        for bad_arg in forbidden_args:
            plan = self._sample_plan(argv=["file", bad_arg])
            with self.assertRaises(LivePolicyError):
                self.validator.validate_plan(plan)

    def test_policy_validator_timeout_bounds(self):
        with self.assertRaises(LivePolicyError):
            self.validator.validate_plan(self._sample_plan(timeout_seconds=15.0))

        with self.assertRaises(LivePolicyError):
            self.validator.validate_plan(self._sample_plan(timeout_seconds=0.0))

    def test_dry_run_execution(self):
        plan = self._sample_plan()
        standalone = LiveDemonstrationWorker(
            approval_manager=None,
            secret_key=self.secret_key,
            clock=lambda: self.clock_val,
            isolation_gate=self.isolation_gate,
        )
        receipt = standalone.execute_plan(plan, approval_token="mock-token-xyz", dry_run=True)

        self.assertEqual(receipt.plan_id, plan.plan_id)
        self.assertEqual(receipt.exit_code, 0)
        self.assertTrue(receipt.cleanup_verified)
        self.assertFalse(receipt.emergency_stopped)
        self.assertIn("DRY RUN", receipt.stdout_preview)

        # Verify HMAC signature
        expected_sig = standalone._sign_receipt(plan.compute_hash(), 0, True)
        self.assertEqual(receipt.signature, expected_sig)

    def test_approval_token_single_use_and_replay_rejection(self):
        plan = self._sample_plan()
        plan_dict = plan.to_dict()

        # 1. Mint real approval request
        rec, token = self.approval_mgr.create_approval_request(
            action_kind="LIVE_DEMO",
            user_id=1,
            chat_id=100,
            plan=plan_dict,
        )

        # 2. Unapproved execution fails
        with self.assertRaises(LivePolicyError):
            self.worker.execute_plan(plan, approval_token=token, dry_run=True)

        # 3. Approve request
        self.approval_mgr.verify_and_resolve_approval(
            rec.approval_id, user_id=1, chat_id=100, decision="APPROVE", token=token
        )

        # 4. First execution succeeds and ATOMICALLY CONSUMES token
        receipt = self.worker.execute_plan(plan, approval_token=token, dry_run=True)
        self.assertEqual(receipt.exit_code, 0)

        # 5. Replaying the consumed token immediately fails closed
        with self.assertRaises(LivePolicyError) as ctx:
            self.worker.execute_plan(plan, approval_token=token, dry_run=True)
        self.assertIn("already consumed", str(ctx.exception).lower())

        # 6. Tampered token fails
        with self.assertRaises(LivePolicyError):
            self.worker.execute_plan(plan, approval_token=token + "tamper", dry_run=True)

    def test_emergency_stop_in_flight_termination(self):
        plan = self._sample_plan()
        standalone = LiveDemonstrationWorker(
            approval_manager=None,
            secret_key=self.secret_key,
            clock=lambda: self.clock_val,
            isolation_gate=self.isolation_gate,
        )
        standalone.set_emergency_stop(True)
        self.assertTrue(standalone.is_emergency_stop_engaged)

        with self.assertRaises(LiveEmergencyStopError):
            standalone.execute_plan(plan, approval_token="token", dry_run=True)

        standalone.set_emergency_stop(False)
        self.assertFalse(standalone.is_emergency_stop_engaged)
        receipt = standalone.execute_plan(plan, approval_token="token", dry_run=True)
        self.assertEqual(receipt.exit_code, 0)

    def test_active_process_registry_termination(self):
        """Verifies that calling set_emergency_stop terminates registered active processes."""
        standalone = LiveDemonstrationWorker(
            approval_manager=None,
            secret_key=self.secret_key,
            clock=lambda: self.clock_val,
            isolation_gate=self.isolation_gate,
        )
        # Spawn an offline sleeping mock subprocess
        py_cmd = [sys.executable, "-c", "import time; time.sleep(10)"]
        proc = subprocess.Popen(py_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            with standalone._proc_lock:
                standalone._active_processes["test-plan-999"] = proc

            self.assertIn("test-plan-999", standalone._active_processes)
            self.assertIsNone(proc.poll())  # Process is running

            # Engage emergency stop
            standalone.set_emergency_stop(True)

            # Process should be terminated
            proc.wait(timeout=2.0)
            self.assertIsNotNone(proc.poll())
            if proc.stdout: proc.stdout.close()
            if proc.stderr: proc.stderr.close()
        finally:
            if proc.poll() is None:
                proc.kill()
            if proc.stdout: proc.stdout.close()
            if proc.stderr: proc.stderr.close()

    def test_nmap_banned_flags_and_port_validation(self):
        # Banned script execution flag
        plan_script = self._sample_plan(
            binary="nmap",
            argv=["nmap", "--script", "default", "127.0.0.1"],
        )
        with self.assertRaises(LivePolicyError) as ctx:
            self.validator.validate_plan(plan_script)
        self.assertIn("prohibited nmap flag", str(ctx.exception).lower())

        # Banned input list flag
        plan_il = self._sample_plan(
            binary="nmap",
            argv=["nmap", "-iL", "/etc/hosts", "127.0.0.1"],
        )
        with self.assertRaises(LivePolicyError):
            self.validator.validate_plan(plan_il)

        # Banned output writing flags
        plan_out = self._sample_plan(
            binary="nmap",
            argv=["nmap", "-oN", "/tmp/leak.txt", "127.0.0.1"],
        )
        with self.assertRaises(LivePolicyError):
            self.validator.validate_plan(plan_out)

        # Valid nmap command
        plan_valid = self._sample_plan(
            binary="nmap",
            argv=["nmap", "-sT", "-p", "80,443", "127.0.0.1"],
        )
        self.assertTrue(self.validator.validate_plan(plan_valid))

        # Invalid port out of bounds
        plan_bad_port = self._sample_plan(
            binary="nmap",
            argv=["nmap", "-p", "99999", "127.0.0.1"],
        )
        with self.assertRaises(LivePolicyError):
            self.validator.validate_plan(plan_bad_port)

    def test_file_argument_must_match_declared_fixtures(self):
        # Referencing arbitrary host file fails
        plan_secret = self._sample_plan(
            binary="strings",
            argv=["strings", "/etc/passwd"],
            fixture_files={"sample.bin": b"dummy"},
        )
        with self.assertRaises(LivePolicyError) as ctx:
            self.validator.validate_plan(plan_secret)
        self.assertIn("absolute file path", str(ctx.exception).lower())

        # Undeclared relative file fails
        plan_undeclared = self._sample_plan(
            binary="strings",
            argv=["strings", "other.bin"],
            fixture_files={"sample.bin": b"dummy"},
        )
        with self.assertRaises(LivePolicyError) as ctx:
            self.validator.validate_plan(plan_undeclared)
        self.assertIn("not an approved fixture file", str(ctx.exception).lower())

    def test_fixture_traversal_blocked(self):
        plan = self._sample_plan(
            fixture_files={"../../evil.txt": "malicious content"},
            argv=["file", "../../evil.txt"],
        )
        standalone = LiveDemonstrationWorker(
            approval_manager=None,
            secret_key=self.secret_key,
            clock=lambda: self.clock_val,
            isolation_gate=self.isolation_gate,
        )
        with self.assertRaises(LivePolicyError) as ctx:
            standalone.execute_plan(plan, approval_token="token", dry_run=False)
        self.assertIn("traversal", str(ctx.exception).lower())

    def test_isolation_gate_refusal_for_unverified_confinement(self):
        # Strict isolation gate requiring container
        strict_gate = LiveIsolationGate(require_confinement=True)
        # Clear test env override
        os.environ.pop("MYCYBERAI_ISOLATION_VERIFIED", None)
        os.environ.pop("MYCYBERAI_TEST_ISOLATION_GATE", None)

        worker = LiveDemonstrationWorker(
            approval_manager=None,
            secret_key=self.secret_key,
            clock=lambda: self.clock_val,
            isolation_gate=strict_gate,
        )
        plan = self._sample_plan()

        # 1. Dry run is allowed
        receipt = worker.execute_plan(plan, approval_token="token", dry_run=True)
        self.assertEqual(receipt.exit_code, 0)

        # 2. Real dispatch is REFUSED fail-closed
        with self.assertRaises(LiveIsolationError) as ctx:
            worker.execute_plan(plan, approval_token="token", dry_run=False)
        self.assertIn("isolation gate", str(ctx.exception).lower())

    def test_confinement_attestation_proof_verification(self):
        attestor = ConfinementAttestor(
            attestation_key=b"attestor-test-key-32b-length-min!",
            clock=lambda: self.clock_val,
        )
        gate = LiveIsolationGate(attestor=attestor, require_confinement=True, clock=lambda: self.clock_val)

        # 1. Bare environment variable alone is explicitly rejected
        os.environ["MYCYBERAI_ISOLATION_VERIFIED"] = "1"
        try:
            with self.assertRaises(LiveIsolationError) as ctx:
                gate.verify_for_execution(dry_run=False, proof=None)
            self.assertIn("unauthenticated environment variable", str(ctx.exception).lower())
        finally:
            os.environ.pop("MYCYBERAI_ISOLATION_VERIFIED", None)

        # 2. Incomplete proof (network not isolated) rejected
        bad_net_proof = attestor.mint_proof(
            proof_id="proof-001",
            issuer="test-runner",
            unprivileged_uid=1001,
            network_isolated=False,
            filesystem_isolated=True,
        )
        with self.assertRaises(LiveIsolationError):
            gate.verify_for_execution(dry_run=False, proof=bad_net_proof)

        # 3. Root UID in proof rejected
        root_proof = attestor.mint_proof(
            proof_id="proof-002",
            issuer="test-runner",
            unprivileged_uid=0,  # root
            network_isolated=True,
            filesystem_isolated=True,
        )
        with self.assertRaises(LiveIsolationError):
            gate.verify_for_execution(dry_run=False, proof=root_proof)

        # 4. Expired proof rejected
        expired_proof = attestor.mint_proof(
            proof_id="proof-003",
            issuer="test-runner",
            unprivileged_uid=1001,
            network_isolated=True,
            filesystem_isolated=True,
            ttl_seconds=-10.0,
        )
        with self.assertRaises(LiveIsolationError):
            gate.verify_for_execution(dry_run=False, proof=expired_proof)

        # 5. Tampered proof signature rejected
        valid_proof = attestor.mint_proof(
            proof_id="proof-004",
            issuer="test-runner",
            unprivileged_uid=1001,
            network_isolated=True,
            filesystem_isolated=True,
            ttl_seconds=300.0,
        )
        tampered_proof = ConfinementProof(
            proof_id=valid_proof.proof_id,
            issuer=valid_proof.issuer,
            system_fingerprint=valid_proof.system_fingerprint,
            unprivileged_uid=valid_proof.unprivileged_uid,
            network_isolated=valid_proof.network_isolated,
            filesystem_isolated=valid_proof.filesystem_isolated,
            created_at=valid_proof.created_at,
            expires_at=valid_proof.expires_at,
            nonce=valid_proof.nonce,
            signature="tampered_signature_0000000000000000000000000000",
        )
        with self.assertRaises(LiveIsolationError):
            gate.verify_for_execution(dry_run=False, proof=tampered_proof)

        # 6. Valid genuine proof passes gate
        gate.verify_for_execution(dry_run=False, proof=valid_proof)
        status = gate.check_isolation(proof=valid_proof)
        self.assertTrue(status["cryptographic_proof_verified"])
        self.assertTrue(status["isolation_ready"])

    def test_child_process_cleanup_and_termination(self):
        """Tests that _terminate_process_tree terminates a process and its child processes."""
        standalone = LiveDemonstrationWorker(
            approval_manager=None,
            secret_key=self.secret_key,
            clock=lambda: self.clock_val,
            isolation_gate=self.isolation_gate,
        )
        # Parent spawns child and sleeps
        code = (
            "import subprocess, sys, time\n"
            "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            "time.sleep(30)\n"
        )
        proc = subprocess.Popen([sys.executable, "-c", code])
        try:
            time.sleep(0.3)  # Allow child to spawn
            self.assertIsNone(proc.poll())
            # Terminate tree
            standalone._terminate_process_tree(proc)
            proc.wait(timeout=3.0)
            self.assertIsNotNone(proc.poll())
        finally:
            if proc.poll() is None:
                proc.kill()

    def test_readiness_checklist(self):
        readiness = self.worker.check_readiness()
        self.assertTrue(readiness["policy_validator_active"])
        self.assertTrue(readiness["loopback_restriction_enforced"])
        self.assertTrue(readiness["emergency_stop_available"])
        self.assertTrue(readiness["approval_manager_configured"])
        self.assertFalse(readiness["kali_ssh_enabled"])  # Gated by default
        self.assertIn("isolation_gate_status", readiness)
        self.assertEqual(readiness["overall_status"], "GATED_READY_FOR_SUPERVISED_APPROVAL")


if __name__ == "__main__":
    unittest.main()

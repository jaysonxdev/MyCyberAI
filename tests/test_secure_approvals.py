"""Unit and security verification tests for the Secure Approval Framework (Milestone H3)."""
import tempfile
import time
import unittest
from pathlib import Path

from mycyberai.approvals import (
    ApprovalExpiredError,
    ApprovalManager,
    ApprovalSecurityError,
    ApprovalStateError,
    STATUS_APPROVED,
    STATUS_CANCELLED,
    STATUS_DENIED,
    STATUS_EXPIRED,
    STATUS_PENDING,
    STATUS_CONSUMED,
)


class TestSecureApprovals(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "test_approvals.sqlite3")
        self.clock_val = 1000.0
        self.manager = ApprovalManager(
            db_path=self.db_path,
            secret_key="top-secret-super-secure-key-32b-min!",
            default_ttl_seconds=120.0,
            clock=lambda: self.clock_val,
        )
        self.sample_plan = {
            "version": 1,
            "experiment_id": "toy_firmware_struct",
            "title": "Toy Firmware Structure",
            "actions": [{"id": 1, "operation": "inspect"}],
        }

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_create_approval_request(self):
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        self.assertEqual(rec.status, STATUS_PENDING)
        self.assertEqual(rec.user_id, 101)
        self.assertEqual(rec.chat_id, 202)
        self.assertEqual(rec.expires_at, 1120.0)
        # Token contains 3 parts
        parts = token.split(":")
        self.assertEqual(len(parts), 3)
        self.assertEqual(parts[0], rec.approval_id[:8])
        self.assertEqual(parts[1], rec.nonce)

    def test_successful_approval_flow(self):
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        resolved = self.manager.verify_and_resolve_approval(
            approval_id=rec.approval_id,
            user_id=101,
            chat_id=202,
            decision="APPROVE",
            token=token,
        )
        self.assertEqual(resolved.status, STATUS_APPROVED)
        self.assertEqual(resolved.resolved_by, 101)
        self.assertEqual(resolved.resolved_at, 1000.0)

    def test_unauthorized_user_or_chat_rejected(self):
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        # Rogue user attempts approval
        with self.assertRaises(ApprovalSecurityError):
            self.manager.verify_and_resolve_approval(
                approval_id=rec.approval_id,
                user_id=999,  # Intruder
                chat_id=202,
                decision="APPROVE",
                token=token,
            )

        # Rogue chat attempts approval
        with self.assertRaises(ApprovalSecurityError):
            self.manager.verify_and_resolve_approval(
                approval_id=rec.approval_id,
                user_id=101,
                chat_id=999,  # Rogue chat
                decision="APPROVE",
                token=token,
            )

    def test_token_tampering_rejected(self):
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        parts = token.split(":")

        # Tampered nonce
        bad_nonce_token = f"{parts[0]}:badnonce1234:{parts[2]}"
        with self.assertRaises(ApprovalSecurityError):
            self.manager.verify_and_resolve_approval(
                approval_id=rec.approval_id,
                user_id=101,
                chat_id=202,
                decision="APPROVE",
                token=bad_nonce_token,
            )

        # Tampered signature
        bad_sig_token = f"{parts[0]}:{parts[1]}:badsignature123"
        with self.assertRaises(ApprovalSecurityError):
            self.manager.verify_and_resolve_approval(
                approval_id=rec.approval_id,
                user_id=101,
                chat_id=202,
                decision="APPROVE",
                token=bad_sig_token,
            )

    def test_expiration_rejection(self):
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
            ttl_seconds=60.0,
        )
        # Advance time past expiration (1000 + 61 = 1061 > 1060)
        self.clock_val = 1061.0

        with self.assertRaises(ApprovalExpiredError):
            self.manager.verify_and_resolve_approval(
                approval_id=rec.approval_id,
                user_id=101,
                chat_id=202,
                decision="APPROVE",
                token=token,
            )

        expired_rec = self.manager.get_approval(rec.approval_id)
        self.assertEqual(expired_rec.status, STATUS_EXPIRED)

    def test_replay_and_duplicate_acceptance_prevention(self):
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        # First approval succeeds
        self.manager.verify_and_resolve_approval(
            approval_id=rec.approval_id,
            user_id=101,
            chat_id=202,
            decision="APPROVE",
            token=token,
        )

        # Replay attempt fails closed
        with self.assertRaises(ApprovalStateError):
            self.manager.verify_and_resolve_approval(
                approval_id=rec.approval_id,
                user_id=101,
                chat_id=202,
                decision="APPROVE",
                token=token,
            )

    def test_denial_flow(self):
        rec, _ = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        resolved = self.manager.verify_and_resolve_approval(
            approval_id=rec.approval_id,
            user_id=101,
            chat_id=202,
            decision="DENY",
        )
        self.assertEqual(resolved.status, STATUS_DENIED)

    def test_emergency_stop_blocks_and_cancels(self):
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        # Engage emergency stop
        self.manager.set_emergency_stop(True)
        self.assertTrue(self.manager.is_emergency_stop_engaged)

        # Pending approval was cancelled
        cancelled_rec = self.manager.get_approval(rec.approval_id)
        self.assertEqual(cancelled_rec.status, STATUS_CANCELLED)

        # Cannot resolve while emergency stop is active
        with self.assertRaises(ApprovalSecurityError):
            self.manager.verify_and_resolve_approval(
                approval_id=rec.approval_id,
                user_id=101,
                chat_id=202,
                decision="APPROVE",
                token=token,
            )

        # Cannot create new approvals
        with self.assertRaises(ApprovalSecurityError):
            self.manager.create_approval_request(
                action_kind="PRACTICAL_DEMONSTRATION",
                user_id=101,
                chat_id=202,
                plan=self.sample_plan,
            )

    def test_consume_approval_flow(self):
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        self.manager.verify_and_resolve_approval(
            approval_id=rec.approval_id,
            user_id=101,
            chat_id=202,
            decision="APPROVE",
            token=token,
        )
        # 1. First consumption succeeds
        consumed = self.manager.consume_approval(
            approval_id=rec.approval_id,
            plan_hash=rec.plan_hash,
            token=token,
        )
        self.assertEqual(consumed.status, STATUS_CONSUMED)

        # 2. Replay consumption fails closed
        with self.assertRaises(ApprovalStateError) as ctx:
            self.manager.consume_approval(
                approval_id=rec.approval_id,
                plan_hash=rec.plan_hash,
                token=token,
            )
        self.assertIn("already consumed", str(ctx.exception).lower())

    def test_consume_unapproved_or_hash_mismatch(self):
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        # Cannot consume while still PENDING
        with self.assertRaises(ApprovalStateError):
            self.manager.consume_approval(rec.approval_id, rec.plan_hash, token=token)

        self.manager.verify_and_resolve_approval(
            approval_id=rec.approval_id,
            user_id=101,
            chat_id=202,
            decision="APPROVE",
            token=token,
        )
        # Cannot consume with wrong plan hash
        with self.assertRaises(ApprovalSecurityError):
            self.manager.consume_approval(rec.approval_id, "wrong_plan_hash_00000000000000000000", token=token)

    def test_consume_concurrency_race(self):
        import concurrent.futures
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        self.manager.verify_and_resolve_approval(
            approval_id=rec.approval_id,
            user_id=101,
            chat_id=202,
            decision="APPROVE",
            token=token,
        )

        successes = 0
        failures = 0

        def try_consume():
            try:
                self.manager.consume_approval(rec.approval_id, rec.plan_hash, token=token)
                return True
            except (ApprovalStateError, ApprovalSecurityError):
                return False

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futures = [ex.submit(try_consume) for _ in range(8)]
            for f in concurrent.futures.as_completed(futures):
                if f.result():
                    successes += 1
                else:
                    failures += 1

        self.assertEqual(successes, 1)
        self.assertEqual(failures, 7)

    def test_consume_approval_caller_identity_verification(self):
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        self.manager.verify_and_resolve_approval(
            approval_id=rec.approval_id,
            user_id=101,
            chat_id=202,
            decision="APPROVE",
            token=token,
        )
        # Wrong user ID fails closed
        with self.assertRaises(ApprovalSecurityError) as ctx:
            self.manager.consume_approval(
                approval_id=rec.approval_id,
                plan_hash=rec.plan_hash,
                token=token,
                caller_user_id=999,
                caller_chat_id=202,
            )
        self.assertIn("user_id", str(ctx.exception).lower())

        # Wrong chat ID fails closed
        with self.assertRaises(ApprovalSecurityError) as ctx:
            self.manager.consume_approval(
                approval_id=rec.approval_id,
                plan_hash=rec.plan_hash,
                token=token,
                caller_user_id=101,
                caller_chat_id=999,
            )
        self.assertIn("chat_id", str(ctx.exception).lower())

        # Correct identity succeeds
        consumed = self.manager.consume_approval(
            approval_id=rec.approval_id,
            plan_hash=rec.plan_hash,
            token=token,
            caller_user_id=101,
            caller_chat_id=202,
        )
        self.assertEqual(consumed.status, STATUS_CONSUMED)

    def test_consume_approval_token_integrity_checks(self):
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        self.manager.verify_and_resolve_approval(
            approval_id=rec.approval_id,
            user_id=101,
            chat_id=202,
            decision="APPROVE",
            token=token,
        )

        # 1. Missing token
        with self.assertRaises(ApprovalSecurityError):
            self.manager.consume_approval(rec.approval_id, rec.plan_hash, token="")

        # 2. Malformed token
        with self.assertRaises(ApprovalSecurityError):
            self.manager.consume_approval(rec.approval_id, rec.plan_hash, token="invalid:token")

        # 3. Tampered nonce
        parts = token.split(":")
        bad_nonce_token = f"{parts[0]}:00000000:{parts[2]}"
        with self.assertRaises(ApprovalSecurityError) as ctx:
            self.manager.consume_approval(rec.approval_id, rec.plan_hash, token=bad_nonce_token)
        self.assertIn("nonce", str(ctx.exception).lower())

        # 4. Tampered signature
        bad_sig_token = f"{parts[0]}:{parts[1]}:badsignature0000"
        with self.assertRaises(ApprovalSecurityError) as ctx:
            self.manager.consume_approval(rec.approval_id, rec.plan_hash, token=bad_sig_token)
        self.assertIn("signature", str(ctx.exception).lower())

        # 5. Expired token
        self.clock_val = 2000.0  # past 1120.0 expiry
        with self.assertRaises(ApprovalExpiredError):
            self.manager.consume_approval(rec.approval_id, rec.plan_hash, token=token)

    def test_attach_audit_receipt(self):
        rec, token = self.manager.create_approval_request(
            action_kind="PRACTICAL_DEMONSTRATION",
            user_id=101,
            chat_id=202,
            plan=self.sample_plan,
        )
        self.manager.verify_and_resolve_approval(
            approval_id=rec.approval_id,
            user_id=101,
            chat_id=202,
            decision="APPROVE",
            token=token,
        )
        self.manager.attach_execution_receipt(
            approval_id=rec.approval_id,
            receipt_id="receipt-test-12345",
            result={"simulated": True, "cleaned_up": True, "exit_code": 0},
        )
        updated = self.manager.get_approval(rec.approval_id)
        self.assertEqual(updated.execution_receipt_id, "receipt-test-12345")
        self.assertEqual(updated.execution_result["simulated"], True)


if __name__ == "__main__":
    unittest.main()

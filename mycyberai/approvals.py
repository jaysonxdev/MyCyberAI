"""Secure Approval Framework: Cryptographic authorization, atomic state transitions, and audit receipts."""
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from typing import Any, Callable
from uuid import uuid4

# Approval States
STATUS_PENDING = "PENDING"
STATUS_APPROVED = "APPROVED"
STATUS_DENIED = "DENIED"
STATUS_EXPIRED = "EXPIRED"
STATUS_CANCELLED = "CANCELLED"
STATUS_CONSUMED = "CONSUMED"

VALID_STATUSES = {
    STATUS_PENDING,
    STATUS_APPROVED,
    STATUS_DENIED,
    STATUS_EXPIRED,
    STATUS_CANCELLED,
    STATUS_CONSUMED,
}


class ApprovalError(Exception):
    """Base exception for approval errors."""


class ApprovalSecurityError(ApprovalError):
    """Unauthorized, tampered, or forged approval attempt."""


class ApprovalExpiredError(ApprovalError):
    """Approval request has expired."""


class ApprovalStateError(ApprovalError):
    """Invalid state transition (e.g. double-approval or replay)."""


@dataclass(frozen=True)
class ApprovalRecord:
    approval_id: str
    action_kind: str
    user_id: int
    chat_id: int
    plan_hash: str
    plan: dict[str, Any]
    nonce: str
    status: str
    created_at: float
    expires_at: float
    resolved_at: float | None
    resolved_by: int | None
    token_signature: str
    execution_receipt_id: str | None
    execution_result: dict[str, Any] | None


class ApprovalManager:
    """Manages cryptographically authenticated, atomic approval workflows."""

    def __init__(
        self,
        db_path: str,
        secret_key: str,
        default_ttl_seconds: float = 120.0,
        clock: Callable[[], float] = time.time,
    ):
        if not secret_key or len(secret_key) < 16:
            raise ValueError("ApprovalManager secret_key must be at least 16 characters")
        self.db_path = db_path
        self.secret_key = secret_key.encode("utf-8")
        self.default_ttl = default_ttl_seconds
        self.clock = clock
        self._emergency_stop = False
        self.initialize()

    @contextmanager
    def _connect(self):
        with closing(sqlite3.connect(self.db_path, timeout=10.0)) as conn, conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn

    def initialize(self):
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS supervised_approvals (
                    approval_id TEXT PRIMARY KEY,
                    action_kind TEXT NOT NULL,
                    user_id INTEGER NOT NULL,
                    chat_id INTEGER NOT NULL,
                    plan_hash TEXT NOT NULL,
                    plan_json TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING'
                        CHECK(status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'CANCELLED', 'CONSUMED')),
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    resolved_at REAL,
                    resolved_by INTEGER,
                    token_signature TEXT NOT NULL,
                    execution_receipt_id TEXT,
                    execution_result_json TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_approvals_lookup 
                    ON supervised_approvals (approval_id, status);
            """)
            conn.commit()

    def set_emergency_stop(self, stop: bool = True):
        """Engage emergency stop latch; blocks and cancels all approvals."""
        self._emergency_stop = stop
        if stop:
            self.cancel_all_pending("Emergency stop engaged")

    @property
    def is_emergency_stop_engaged(self) -> bool:
        return self._emergency_stop

    def compute_signature(
        self,
        approval_id: str,
        user_id: int,
        chat_id: int,
        action_kind: str,
        plan_hash: str,
        nonce: str,
        expires_at: float,
    ) -> str:
        """Compute HMAC-SHA256 signature binding all security attributes."""
        canonical_msg = f"APPROVE:{approval_id}:{user_id}:{chat_id}:{action_kind}:{plan_hash}:{nonce}:{expires_at:.3f}"
        return hmac.new(self.secret_key, canonical_msg.encode("utf-8"), hashlib.sha256).hexdigest()

    def create_approval_request(
        self,
        action_kind: str,
        user_id: int,
        chat_id: int,
        plan: dict[str, Any],
        ttl_seconds: float | None = None,
    ) -> tuple[ApprovalRecord, str]:
        """Create a persistent approval record and return (record, approval_token)."""
        if self._emergency_stop:
            raise ApprovalSecurityError("Cannot create approval: Emergency stop engaged")

        from .supervised import plan_hash as compute_plan_hash
        now = self.clock()
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl
        expires_at = now + ttl
        approval_id = str(uuid4())
        phash = compute_plan_hash(plan)
        nonce = secrets.token_hex(8)

        signature = self.compute_signature(
            approval_id=approval_id,
            user_id=user_id,
            chat_id=chat_id,
            action_kind=action_kind,
            plan_hash=phash,
            nonce=nonce,
            expires_at=expires_at,
        )

        # Token format: <approval_id[:8]>:<nonce>:<signature[:16]>
        token = f"{approval_id[:8]}:{nonce}:{signature[:16]}"

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO supervised_approvals (
                    approval_id, action_kind, user_id, chat_id, plan_hash,
                    plan_json, nonce, status, created_at, expires_at,
                    token_signature
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)
                """,
                (
                    approval_id,
                    action_kind,
                    user_id,
                    chat_id,
                    phash,
                    json.dumps(plan, sort_keys=True),
                    nonce,
                    now,
                    expires_at,
                    signature,
                ),
            )
            conn.commit()

        rec = self.get_approval(approval_id)
        assert rec is not None
        return rec, token

    def get_approval(self, approval_id: str) -> ApprovalRecord | None:
        """Fetch approval record by exact ID or prefix."""
        with self._connect() as conn:
            if len(approval_id) == 8:
                row = conn.execute(
                    "SELECT * FROM supervised_approvals WHERE approval_id LIKE ? LIMIT 1",
                    (f"{approval_id}%",),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM supervised_approvals WHERE approval_id = ?",
                    (approval_id,),
                ).fetchone()

            if not row:
                return None

            item = dict(row)
            return ApprovalRecord(
                approval_id=item["approval_id"],
                action_kind=item["action_kind"],
                user_id=item["user_id"],
                chat_id=item["chat_id"],
                plan_hash=item["plan_hash"],
                plan=json.loads(item["plan_json"]),
                nonce=item["nonce"],
                status=item["status"],
                created_at=item["created_at"],
                expires_at=item["expires_at"],
                resolved_at=item["resolved_at"],
                resolved_by=item["resolved_by"],
                token_signature=item["token_signature"],
                execution_receipt_id=item["execution_receipt_id"],
                execution_result=json.loads(item["execution_result_json"]) if item["execution_result_json"] else None,
            )

    def verify_and_resolve_approval(
        self,
        approval_id: str,
        user_id: int,
        chat_id: int,
        decision: str,  # "APPROVE" or "DENY"
        token: str | None = None,
    ) -> ApprovalRecord:
        """Atomically verify security attributes and transition state."""
        if self._emergency_stop:
            raise ApprovalSecurityError("Approval rejected: Emergency stop engaged")

        now = self.clock()
        rec = self.get_approval(approval_id)
        if not rec:
            raise ApprovalSecurityError("Unknown approval ID")

        # Identity validation
        if user_id != rec.user_id or chat_id != rec.chat_id:
            raise ApprovalSecurityError("Unauthorized caller cannot resolve approval")

        # Check existing status
        if rec.status != STATUS_PENDING:
            raise ApprovalStateError(f"Approval is already resolved with status: {rec.status}")

        # Check expiration
        if now > rec.expires_at:
            self._expire_record(rec.approval_id)
            raise ApprovalExpiredError("Approval has expired")

        # Token cryptographic verification (required for APPROVE)
        if decision.upper() == "APPROVE":
            if not token:
                raise ApprovalSecurityError("Approval token required for authorization")
            expected_sig = self.compute_signature(
                approval_id=rec.approval_id,
                user_id=rec.user_id,
                chat_id=rec.chat_id,
                action_kind=rec.action_kind,
                plan_hash=rec.plan_hash,
                nonce=rec.nonce,
                expires_at=rec.expires_at,
            )
            # Token contains: <id_pfx>:<nonce>:<sig_pfx>
            parts = token.split(":")
            if len(parts) != 3:
                raise ApprovalSecurityError("Malformed approval token")
            token_nonce = parts[1]
            token_sig = parts[2]
            if not secrets.compare_digest(token_nonce, rec.nonce):
                raise ApprovalSecurityError("Token nonce mismatch")
            if not secrets.compare_digest(token_sig, expected_sig[:16]):
                raise ApprovalSecurityError("Token cryptographic signature invalid")

            target_status = STATUS_APPROVED
        elif decision.upper() == "DENY":
            target_status = STATUS_DENIED
        else:
            raise ValueError(f"Invalid decision: {decision}. Must be 'APPROVE' or 'DENY'")

        # Atomic Compare-And-Swap update
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.execute(
                """
                UPDATE supervised_approvals
                SET status = ?, resolved_at = ?, resolved_by = ?
                WHERE approval_id = ? AND status = 'PENDING'
                """,
                (target_status, now, user_id, rec.approval_id),
            )
            if cursor.rowcount != 1:
                conn.rollback()
                raise ApprovalStateError("Concurrent state modification; approval already resolved")
            conn.commit()

        updated = self.get_approval(rec.approval_id)
        assert updated is not None
        return updated

    def consume_approval(
        self,
        approval_id: str,
        plan_hash: str,
        token: str,
        caller_user_id: int | None = None,
        caller_chat_id: int | None = None,
    ) -> ApprovalRecord:
        """Atomically consume an approved authorization token for single-use execution.
        
        Guarantees:
        - Atomic transition from APPROVED -> CONSUMED via BEGIN IMMEDIATE CAS.
        - Checks emergency stop latch.
        - Verifies approval record exists.
        - Verifies caller user_id and chat_id (if provided).
        - Verifies status is strictly APPROVED (rejects PENDING, DENIED, CANCELLED, EXPIRED, CONSUMED).
        - Verifies unexpired timestamp (clock <= expires_at).
        - Verifies plan hash matches plan_hash.
        - Verifies token syntax, nonce, and cryptographic signature.
        - Fails closed on any mismatch, race condition, or replay attempt.
        """
        if self._emergency_stop:
            raise ApprovalSecurityError("Consumption rejected: Emergency stop engaged")

        now = self.clock()
        rec = self.get_approval(approval_id)
        if not rec:
            raise ApprovalSecurityError(f"Unknown approval ID: {approval_id}")

        # 1. Caller identity validation (if provided)
        if caller_user_id is not None and caller_user_id != rec.user_id:
            raise ApprovalSecurityError("Caller user_id does not match approval record")
        if caller_chat_id is not None and caller_chat_id != rec.chat_id:
            raise ApprovalSecurityError("Caller chat_id does not match approval record")

        # 2. Status verification
        if rec.status == STATUS_CONSUMED:
            raise ApprovalStateError("Token already consumed: single-use execution tokens cannot be replayed")
        if rec.status != STATUS_APPROVED:
            raise ApprovalStateError(f"Cannot consume approval with status '{rec.status}' (expected '{STATUS_APPROVED}')")

        # 3. Expiration verification
        if now > rec.expires_at:
            self._expire_record(rec.approval_id)
            raise ApprovalExpiredError("Approval has expired")

        # 4. Plan hash verification
        if not secrets.compare_digest(rec.plan_hash, plan_hash):
            raise ApprovalSecurityError("Plan hash mismatch: authorization is bound to a different plan")

        # 5. Token cryptographic verification (mandatory)
        if not token or not isinstance(token, str):
            raise ApprovalSecurityError("Valid operator authorization token required for consumption")

        parts = token.split(":")
        if len(parts) != 3:
            raise ApprovalSecurityError("Malformed approval token")
        token_id_pfx, token_nonce, token_sig = parts

        if not secrets.compare_digest(token_id_pfx, rec.approval_id[:8]):
            raise ApprovalSecurityError("Token ID prefix mismatch")
        if not secrets.compare_digest(token_nonce, rec.nonce):
            raise ApprovalSecurityError("Token nonce mismatch")

        expected_sig = self.compute_signature(
            approval_id=rec.approval_id,
            user_id=rec.user_id,
            chat_id=rec.chat_id,
            action_kind=rec.action_kind,
            plan_hash=rec.plan_hash,
            nonce=rec.nonce,
            expires_at=rec.expires_at,
        )
        if not secrets.compare_digest(token_sig, expected_sig[:16]):
            raise ApprovalSecurityError("Token cryptographic signature invalid")

        # 6. Atomic Compare-And-Swap update in SQLite
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.execute(
                """
                UPDATE supervised_approvals
                SET status = ?, resolved_at = ?
                WHERE approval_id = ? AND plan_hash = ? AND status = 'APPROVED'
                """,
                (STATUS_CONSUMED, now, rec.approval_id, plan_hash),
            )
            if cursor.rowcount != 1:
                conn.rollback()
                raise ApprovalStateError("Concurrent state modification or token already consumed")
            conn.commit()

        updated = self.get_approval(rec.approval_id)
        assert updated is not None
        return updated

    def attach_execution_receipt(
        self,
        approval_id: str,
        receipt_id: str,
        result: dict[str, Any],
    ):
        """Record the audit receipt of the executed simulation."""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE supervised_approvals
                SET execution_receipt_id = ?, execution_result_json = ?
                WHERE approval_id = ?
                """,
                (receipt_id, json.dumps(result), approval_id),
            )
            conn.commit()

    def _expire_record(self, approval_id: str):
        with self._connect() as conn:
            conn.execute(
                "UPDATE supervised_approvals SET status = 'EXPIRED' WHERE approval_id = ? AND status = 'PENDING'",
                (approval_id,),
            )
            conn.commit()

    def cancel_all_pending(self, reason: str = "Admin cancellation") -> int:
        now = self.clock()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE supervised_approvals
                SET status = 'CANCELLED', resolved_at = ?
                WHERE status = 'PENDING'
                """,
                (now,),
            )
            conn.commit()
            return cursor.rowcount

"""Fail-closed approval verification and durable authorization record management.

Remediated for durable replay protection across process restarts:
1. Durable SQLite-backed or atomic ledger state store for consumed nonces.
2. Fail-closed error handling: any state store corruption or error blocks authorization.
3. Strict binding to approved loopback endpoint (http://127.0.0.1:11434) and canonical settings hash.
4. Enforced maximum expiry window (<= 24 hours) and rejection of post-dated or inverted approvals.
5. Cryptographic HMAC-SHA256 signature verification over canonical record fields.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import logging
import os
import sqlite3
import secrets
from contextlib import closing
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional, Set, Tuple

from .models import APPROVED_MODEL_TAG, SETTINGS_CANONICAL_SHA256

logger = logging.getLogger(__name__)

# Maximum allowable approval lifetime
MAX_APPROVAL_LIFETIME = datetime.timedelta(hours=24)
APPROVED_ENDPOINTS = {"http://127.0.0.1:11434", "http://localhost:11434"}


@dataclass
class ApprovalRecord:
    approval_id: str
    issuer: str
    subject_scope: str
    model_tag: str
    issued_at_iso: str
    expires_at_iso: str
    nonce: str
    signature: str
    endpoint_url: str = "http://127.0.0.1:11434"
    settings_hash: str = SETTINGS_CANONICAL_SHA256
    protocol_version: int = 1
    request_sha256: str = ""
    store_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ApprovalAuthority:
    """Fail-closed cryptographic approval validator with durable replay protection."""

    def __init__(
        self,
        authority_secret: Optional[bytes] = None,
        trusted_issuers: Optional[Set[str]] = None,
        state_file: Optional[Path] = None,
        require_existing_store: bool = False,
    ):
        self.authority_secret = authority_secret
        self.trusted_issuers = trusted_issuers or set()
        self.state_file = Path(state_file) if state_file else None
        self.require_existing_store = require_existing_store
        self.in_memory_nonces: Set[str] = set()
        self._init_state_store()

    def _init_state_store(self) -> None:
        """Initializes durable SQLite state store for anti-replay persistence across restarts."""
        if not self.state_file:
            return
        if self.require_existing_store:
            self._state_store_broken = not self.state_file.is_file()
            return
        conn = None
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.state_file), timeout=5.0)
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS consumed_nonces (
                    nonce TEXT PRIMARY KEY,
                    approval_id TEXT NOT NULL,
                    consumed_at_iso TEXT NOT NULL
                )
                """
            )
            conn.commit()
        except Exception as exc:
            logger.error(f"Fail-Closed: Failed to initialize durable state store: {exc}")
            self._state_store_broken = True
            return
        finally:
            if conn:
                conn.close()
        self._state_store_broken = False

    def is_nonce_consumed(self, nonce: str) -> bool:
        """Checks if a nonce has already been consumed in memory or in durable storage."""
        if nonce in self.in_memory_nonces:
            return True
        if not self.state_file:
            return False
        if getattr(self, "_state_store_broken", False):
            raise RuntimeError("Fail-Closed: Durable state store is in an error state.")
        conn = None
        try:
            conn = sqlite3.connect(self.state_file.resolve().as_uri() + "?mode=rw", uri=True, timeout=5.0)
            cur = conn.cursor()
            cur.execute("SELECT 1 FROM consumed_nonces WHERE nonce = ?", (nonce,))
            row = cur.fetchone()
            return row is not None
        except Exception as exc:
            raise RuntimeError(f"Fail-Closed: State store read failure: {exc}") from exc
        finally:
            if conn:
                conn.close()

    def consume_nonce(self, nonce: str, approval_id: str) -> None:
        """Durably consumes a nonce to prevent replay attacks across restarts."""
        self.in_memory_nonces.add(nonce)
        if not self.state_file:
            return
        if getattr(self, "_state_store_broken", False):
            raise RuntimeError("Fail-Closed: Durable state store is in an error state.")
        conn = None
        try:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            conn = sqlite3.connect(self.state_file.resolve().as_uri() + "?mode=rw", uri=True, timeout=5.0)
            conn.execute(
                "INSERT INTO consumed_nonces (nonce, approval_id, consumed_at_iso) VALUES (?, ?, ?)",
                (nonce, approval_id, now_iso),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            raise RuntimeError(f"Replay detected: Nonce '{nonce}' has already been consumed.")
        except Exception as exc:
            raise RuntimeError(f"Fail-Closed: State store write failure: {exc}") from exc
        finally:
            if conn:
                conn.close()

    def compute_signature(self, record_dict: Dict[str, Any]) -> str:
        """Computes deterministic HMAC-SHA256 signature over canonical record fields."""
        if not self.authority_secret:
            raise RuntimeError("Cannot compute signature without authority secret.")
        if record_dict.get("protocol_version", 1) == 2:
            body = dict(record_dict)
            body.pop("signature", None)
            message = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            return hmac.new(self.authority_secret, message, hashlib.sha256).hexdigest()
        fields_to_sign = [
            str(record_dict.get("approval_id", "")),
            str(record_dict.get("issuer", "")),
            str(record_dict.get("subject_scope", "")),
            str(record_dict.get("model_tag", "")),
            str(record_dict.get("endpoint_url", "http://127.0.0.1:11434")),
            str(record_dict.get("settings_hash", SETTINGS_CANONICAL_SHA256)),
            str(record_dict.get("issued_at_iso", "")),
            str(record_dict.get("expires_at_iso", "")),
            str(record_dict.get("nonce", "")),
        ]
        message = "|".join(fields_to_sign).encode("utf-8")
        return hmac.new(self.authority_secret, message, hashlib.sha256).hexdigest()

    def verify_approval(
        self,
        approval_record: Any,
        expected_scope: str = "mycyberai:gate_c:pilot",
        expected_model: str = APPROVED_MODEL_TAG,
        expected_endpoint: str = "http://127.0.0.1:11434",
        current_time: Optional[datetime.datetime] = None,
        expected_request_sha256: Optional[str] = None,
        require_durable: bool = False,
    ) -> Tuple[bool, str]:
        """Validates approval record with durable replay protection and fail-closed checks."""
        # 1. Authority must be configured
        if not self.authority_secret or not self.trusted_issuers:
            return False, "Fail-Closed: No trusted approval authority is provisioned in this environment."

        # 2. State store health check
        if getattr(self, "_state_store_broken", False):
            return False, "Fail-Closed: Durable state store is corrupted or unavailable."

        # 3. Record must be an ApprovalRecord or dict
        if not isinstance(approval_record, (ApprovalRecord, dict)):
            return False, "Malformed approval: Approval must be an ApprovalRecord instance or structured dictionary."

        rec = asdict(approval_record) if isinstance(approval_record, ApprovalRecord) else dict(approval_record)

        # 4. Check required fields
        required_fields = [
            "approval_id",
            "issuer",
            "subject_scope",
            "model_tag",
            "issued_at_iso",
            "expires_at_iso",
            "nonce",
            "signature",
        ]
        for rf in required_fields:
            if type(rec.get(rf)) is not str or not rec[rf].strip():
                return False, f"Malformed approval: Missing or blank required field '{rf}'."

        # 5. Check trusted issuer
        if rec["issuer"] not in self.trusted_issuers:
            return False, f"Untrusted issuer: '{rec['issuer']}'. Must be in {self.trusted_issuers}."

        # 6. Check scope
        if rec["subject_scope"] != expected_scope:
            return False, f"Scope mismatch: Approval is for '{rec['subject_scope']}', required '{expected_scope}'."

        # 7. Check model tag
        if rec["model_tag"] != expected_model:
            return False, f"Model mismatch: Approval is for model '{rec['model_tag']}', required '{expected_model}'."

        # 8. Check endpoint binding
        rec_endpoint = rec.get("endpoint_url", "http://127.0.0.1:11434")
        if rec_endpoint not in APPROVED_ENDPOINTS or rec_endpoint != expected_endpoint:
            return False, f"Endpoint mismatch: Approval is bound to '{rec_endpoint}', expected '{expected_endpoint}'."

        # 9. Check settings hash binding
        rec_settings_hash = rec.get("settings_hash", SETTINGS_CANONICAL_SHA256)
        if rec_settings_hash != SETTINGS_CANONICAL_SHA256:
            return False, f"Settings mismatch: Approval settings hash '{rec_settings_hash}' does not match canonical '{SETTINGS_CANONICAL_SHA256}'."

        # 10. Check timestamps and maximum expiry window
        now = current_time or datetime.datetime.now(datetime.timezone.utc)
        try:
            issued_dt = datetime.datetime.fromisoformat(rec["issued_at_iso"])
            if issued_dt.tzinfo is None:
                issued_dt = issued_dt.replace(tzinfo=datetime.timezone.utc)

            expires_dt = datetime.datetime.fromisoformat(rec["expires_at_iso"])
            if expires_dt.tzinfo is None:
                expires_dt = expires_dt.replace(tzinfo=datetime.timezone.utc)

            # Inverted timestamp check
            if expires_dt <= issued_dt:
                return False, "Malformed approval: Expiration timestamp must be strictly after issuance timestamp."

            # Post-dated approval check
            if issued_dt > now + datetime.timedelta(minutes=5):
                return False, "Post-dated approval: Issuance timestamp is in the future."

            # Maximum lifetime check
            if (expires_dt - issued_dt) > MAX_APPROVAL_LIFETIME:
                return False, f"Approval duration exceeds maximum allowable limit of {MAX_APPROVAL_LIFETIME}."

            # Expiration check
            if now >= expires_dt:
                return False, f"Expired approval: Approval expired at {rec['expires_at_iso']}."
        except Exception as exc:
            return False, f"Invalid date formatting in approval: {exc}"

        # 11. Durable replay prevention check (nonce)
        nonce = rec["nonce"]
        try:
            if self.is_nonce_consumed(nonce):
                return False, f"Replay detected: Nonce '{nonce}' has already been consumed."
        except Exception as exc:
            return False, f"Fail-Closed: State store error during replay check: {exc}"

        # 12. Cryptographic signature check
        expected_sig = self.compute_signature(rec)
        if len(rec["signature"]) != 64 or any(c not in "0123456789abcdef" for c in rec["signature"]) or not hmac.compare_digest(expected_sig, rec["signature"]):
            return False, "Cryptographic signature verification failed: Fake or tampered approval."

        # Live v2 approvals bind a single exact request and a provisioned store.
        if require_durable:
            if type(self.authority_secret) is not bytes or len(self.authority_secret) < 32:
                return False, "Fail-Closed: Live authority requires at least 32 random secret bytes."
            if (type(rec.get("protocol_version")) is not int or rec["protocol_version"] != 2
                or not expected_request_sha256 or rec.get("request_sha256") != expected_request_sha256
                or rec.get("endpoint_url") != expected_endpoint
                or rec.get("settings_hash") != SETTINGS_CANONICAL_SHA256):
                return False, "Fail-Closed: Live approval must bind the exact v2 request, endpoint and settings."
            if (not datetime.datetime.fromisoformat(rec["issued_at_iso"]).tzinfo
                or not datetime.datetime.fromisoformat(rec["expires_at_iso"]).tzinfo or issued_dt > now):
                return False, "Fail-Closed: Live approval issuance must be timezone-aware and not in the future."
        # 13. Consume nonce atomically, including the live-store identity check.
        try:
            if require_durable:
                self._consume_live_nonce(rec)
            else:
                self.consume_nonce(nonce, rec["approval_id"])
        except Exception as exc:
            return False, f"Fail-Closed: Failed to persist consumed nonce: {exc}"

        return True, "Approval record verified successfully."

    @classmethod
    def provision(cls, state_file: Path, authority_secret: bytes, trusted_issuers: Set[str]):
        """Explicit owner provisioning only; never called automatically by a live run."""
        from .paths import external_path
        path = external_path(state_file)
        if type(authority_secret) is not bytes or len(authority_secret) < 32 or not trusted_issuers:
            raise ValueError("Provisioning requires a strong owner-held key and trusted issuer labels")
        # Exclusive creation preserves any existing store, including a damaged one.
        with path.open("xb"):
            pass
        store_id = secrets.token_hex(32)
        tag = hmac.new(authority_secret, ("qwen-eval-store-v2:" + store_id).encode(), hashlib.sha256).hexdigest()
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)) as db:
            with db:
                db.execute("CREATE TABLE consumed_nonces (nonce TEXT PRIMARY KEY, approval_id TEXT NOT NULL, consumed_at_iso TEXT NOT NULL)")
                db.execute("CREATE TABLE authority_store (singleton INTEGER PRIMARY KEY CHECK(singleton=1), store_id TEXT NOT NULL, mac TEXT NOT NULL)")
                db.execute("INSERT INTO authority_store VALUES (1, ?, ?)", (store_id, tag))
        return cls(authority_secret, trusted_issuers, path, require_existing_store=True)

    def _live_store_id(self, db):
        row = db.execute("SELECT store_id, mac FROM authority_store WHERE singleton=1").fetchone()
        if not row or type(row[0]) is not str or len(row[0]) != 64 or type(row[1]) is not str:
            raise RuntimeError("Missing or invalid provisioned replay-store identity")
        expected = hmac.new(self.authority_secret, ("qwen-eval-store-v2:" + row[0]).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, row[1]):
            raise RuntimeError("Invalid replay-store authentication")
        return row[0]

    def live_store_id(self):
        from .paths import external_path
        if not self.state_file or getattr(self, "_state_store_broken", False):
            raise RuntimeError("Fail-Closed: A provisioned durable replay store is required")
        path = external_path(self.state_file, must_exist=True)
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=5)) as db:
            return self._live_store_id(db)

    def _consume_live_nonce(self, rec):
        from .paths import external_path
        if not self.state_file:
            raise RuntimeError("A durable replay store is required")
        path = external_path(self.state_file, must_exist=True)
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=5)) as db:
            with db:
                db.execute("BEGIN IMMEDIATE")
                if self._live_store_id(db) != rec.get("store_id"):
                    raise RuntimeError("Approval belongs to a different replay store")
                db.execute("INSERT INTO consumed_nonces VALUES (?, ?, ?)",
                           (rec["nonce"], rec["approval_id"], datetime.datetime.now(datetime.timezone.utc).isoformat()))
        self.in_memory_nonces.add(rec["nonce"])

"""Explicit, fail-closed authorization and approval engine (Phase 10B & 10E).

Guarantees:
- Default-deny: Nothing executes without an explicit, active, valid approval token.
- Scope boundary enforcement: Target host, path, or port must strictly fall inside authorized scope.
- Single-use nonce tokens: Tokens are consumed upon simulation execution; replay is blocked.
- Action-bound approvals: Approvals bind action_type, target, and parameters via SHA-256 hash.
  Approval for one action NEVER authorizes a different action.
- Expiration & revocation: Expired or explicitly revoked approvals are rejected.
- Zero bypass: No bypass flag or test-mode backdoor exists.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import secrets
import posixpath
from urllib.parse import urlsplit
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, Optional, Tuple

from .models import (
    ActionProposal,
    ApprovalStatus,
    ExerciseDefinition,
    LabSession,
    RiskClassification,
    TargetScope,
    AuditAction,
)
from .audit import AuditJournal


class ScopeViolationError(ValueError):
    """Raised when a proposed target violates authorized exercise scope."""
    pass


class ApprovalExpiredError(ValueError):
    """Raised when an approval token has passed its expiration timestamp."""
    pass


class ApprovalRevokedError(ValueError):
    """Raised when an approval token has been explicitly revoked."""
    pass


class ApprovalReplayError(ValueError):
    """Raised when attempting to reuse an already consumed approval token."""
    pass


class ApprovalMismatchError(ValueError):
    """Raised when an approval token does not match the proposed action or session."""
    pass


class ApprovalManager:
    """Manages action proposals, scope evaluation, and fail-closed approval state."""

    def __init__(self, audit_journal: Optional[AuditJournal] = None):
        self.audit = audit_journal or AuditJournal()

    @staticmethod
    def compute_action_hash(action_type, target, parameters, command_preview="", *, context=None):
        payload=dict(action_type=action_type,target=target,parameters=parameters,
                     command_preview=command_preview,context=context or {},version=2)
        return hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()

    def proposal_hash(self, proposal, *, action_type=None, target=None, parameters=None):
        fields=proposal.model_dump(mode='json',exclude={'action_hash','approval_status','approval_token','decision_reason','decided_at'})
        action=fields.pop('action_type');host=fields.pop('target');params=fields.pop('parameters');command=fields.pop('command_preview')
        return self.compute_action_hash(action if action_type is None else action_type,
            host if target is None else target,params if parameters is None else parameters,command,context=fields)

    def validate_target_scope(self, target, scope, parameters):
        """Check virtual POSIX paths and explicit network targets without host I/O."""
        if not (scope.allowed_hosts or scope.allowed_cidrs or scope.allowed_paths):
            return False,'Scope has no allowed targets'
        paths=[parameters[k] for k in ('path','log','pcap') if k in parameters]
        canonical=[]
        for path in paths:
            if not isinstance(path,str) or not path.startswith('/') or path.startswith('//') or any(c in path for c in ('\\','%',chr(0))):
                return False,'Ambiguous or non-absolute virtual path'
            normalized=posixpath.normpath(path)
            if scope.allowed_paths and not any(normalized==posixpath.normpath(root) or normalized.startswith(posixpath.normpath(root).rstrip('/')+'/') for root in scope.allowed_paths):
                return False,'Canonical path falls outside allowed directories'
            canonical.append(normalized)
        if scope.allowed_paths and not paths:
            return False,'Required path is missing'
        targets=[target]+[parameters[k] for k in ('host','node') if k in parameters]
        ports=[]
        for value in targets:
            if not isinstance(value,str) or not value.strip() or any(c.isspace() or c in '/\\@?#%' for c in value.strip()):
                return False,'Malformed target'
            value=value.strip().lower()
            try:
                try:
                    host=str(ipaddress.ip_address(value));port=None
                except ValueError:
                    parsed=urlsplit('//'+value);host=parsed.hostname;port=parsed.port
                    if value.endswith(':'):raise ValueError()
                    if not host or parsed.username or parsed.password:raise ValueError()
                if port is not None:ports.append(port)
                cidr_match=False
                for cidr in scope.allowed_cidrs:
                    try:cidr_match |= ipaddress.ip_address(host) in ipaddress.ip_network(cidr)
                    except ValueError:pass
                if (scope.allowed_hosts or scope.allowed_cidrs) and host not in [h.lower() for h in scope.allowed_hosts] and not cidr_match:
                    return False,'Target outside allowed hosts/subnets'
            except ValueError:
                return False,'Malformed target or port'
        for key in ('port','ports'):
            if key in parameters:
                supplied=parameters[key] if isinstance(parameters[key],list) else str(parameters[key]).split(',')
                for port in supplied:
                    if isinstance(port,bool) or not str(port).isdigit():return False,'Malformed port'
                    ports.append(int(port))
        if any(not 1<=port<=65535 or port not in scope.allowed_ports for port in ports):
            return False,'Port outside allowed ports'
        for forbidden in scope.forbidden_targets:
            if forbidden=='*' or any(forbidden.lower() in str(value).lower() for value in targets+paths+canonical):
                return False,'Explicit forbidden target/path'
        return True,'Target is within authorized virtual scope'

    def create_proposal(
        self,
        session: LabSession,
        exercise: ExerciseDefinition,
        action_type: str,
        title: str,
        command_preview: str,
        target: str,
        parameters: Dict[str, Any],
        risk_level: RiskClassification = RiskClassification.LOW,
        ttl_minutes: int = 10,
    ) -> ActionProposal:
        """Create a new action proposal after verifying target scope."""
        correlation_id = f"prop-{secrets.token_hex(6)}"

        # 1. Verify action type is permitted for this exercise
        if action_type not in exercise.allowed_action_types:
            self.audit.record_event(
                action=AuditAction.SCOPE_CHECK_FAILED,
                reason_code="ACTION_TYPE_NOT_ALLOWED",
                correlation_id=correlation_id,
                session_id=session.session_id,
                user_id=session.user_id,
                details={"action_type": action_type, "allowed": exercise.allowed_action_types},
            )
            raise ScopeViolationError(f"Action type '{action_type}' is not authorized for exercise '{exercise.exercise_id}'")

        # 2. Validate Target Scope (Fail-closed)
        in_scope, reason = self.validate_target_scope(target, exercise.scope, parameters)
        if not in_scope:
            self.audit.record_event(
                action=AuditAction.SCOPE_CHECK_FAILED,
                reason_code="SCOPE_OUT_OF_BOUNDS",
                correlation_id=correlation_id,
                session_id=session.session_id,
                user_id=session.user_id,
                details={"target": target, "reason": reason, "scope": exercise.scope.model_dump()},
            )
            raise ScopeViolationError(f"Scope violation: {reason}")

        self.audit.record_event(
            action=AuditAction.SCOPE_CHECK_PASSED,
            reason_code="SCOPE_VERIFIED",
            correlation_id=correlation_id,
            session_id=session.session_id,
            user_id=session.user_id,
            details={"target": target, "parameters": parameters},
        )

        # 3. Create proposal object
        action_hash = ""
        now = datetime.now(timezone.utc)
        valid_until = (now + timedelta(minutes=ttl_minutes)).isoformat()
        proposal_id = f"prop-{secrets.token_hex(8)}"

        proposal = ActionProposal(
            proposal_id=proposal_id,
            session_id=session.session_id,
            user_id=session.user_id,
            exercise_id=exercise.exercise_id,
            action_type=action_type,
            title=title,
            command_preview=command_preview,
            target=target,
            parameters=parameters,
            action_hash=action_hash,
            risk_level=risk_level,
            created_at=now.isoformat(),
            valid_until=valid_until,
            approval_status=ApprovalStatus.PENDING,
        )

        proposal.action_hash = self.proposal_hash(proposal)

        self.audit.record_event(
            action=AuditAction.ACTION_PROPOSED,
            reason_code="PROPOSAL_CREATED",
            correlation_id=correlation_id,
            session_id=session.session_id,
            user_id=session.user_id,
            details={
                "proposal_id": proposal_id,
                "action_type": action_type,
                "command_preview": command_preview,
                "risk_level": risk_level.value,
                "valid_until": valid_until,
            },
        )

        return proposal

    def record_decision(
        self,
        proposal: ActionProposal,
        deciding_user_id: str,
        approved: bool,
        reason: Optional[str] = None,
    ) -> ActionProposal:
        """Record explicit human approval or denial of a proposal."""
        # Check expiry
        now = datetime.now(timezone.utc)
        expiry_dt = datetime.fromisoformat(proposal.valid_until)
        if now >= expiry_dt:
            proposal.approval_status = ApprovalStatus.EXPIRED
            proposal.decision_reason = "Proposal expired before decision"
            self.audit.record_event(
                action=AuditAction.APPROVAL_EXPIRED,
                reason_code="DECISION_AFTER_EXPIRY",
                correlation_id=proposal.proposal_id,
                session_id=proposal.session_id,
                user_id=deciding_user_id,
                details={"proposal_id": proposal.proposal_id},
            )
            raise ApprovalExpiredError("This proposal has already expired and cannot be approved.")

        if self.proposal_hash(proposal) != proposal.action_hash:
            raise ApprovalMismatchError("Proposal changed since creation; new approval required")

        # Check existing status
        if proposal.approval_status != ApprovalStatus.PENDING:
            raise ValueError(f"Proposal is already in status '{proposal.approval_status.value}'")

        proposal.decided_at = now.isoformat()
        proposal.decision_reason = reason or ("Approved by user" if approved else "Denied by user")

        if approved:
            proposal.approval_status = ApprovalStatus.APPROVED
            # Generate single-use cryptographic approval nonce
            proposal.approval_token = f"tok-{secrets.token_urlsafe(24)}"
            self.audit.record_event(
                action=AuditAction.APPROVAL_GRANTED,
                reason_code="USER_EXPLICIT_APPROVAL",
                correlation_id=proposal.proposal_id,
                session_id=proposal.session_id,
                user_id=deciding_user_id,
                details={"proposal_id": proposal.proposal_id, "risk": proposal.risk_level.value,
                         "action_hash": proposal.action_hash,
                         "token_sha256": hashlib.sha256(proposal.approval_token.encode()).hexdigest(),
                         "actor_kind": "LOCAL_USER_LABEL_NOT_AUTHENTICATED_IDENTITY"},
            )
        else:
            proposal.approval_status = ApprovalStatus.DENIED
            self.audit.record_event(
                action=AuditAction.APPROVAL_DENIED,
                reason_code="USER_DENIED",
                correlation_id=proposal.proposal_id,
                session_id=proposal.session_id,
                user_id=deciding_user_id,
                details={"proposal_id": proposal.proposal_id, "reason": proposal.decision_reason},
            )

        return proposal

    def revoke_approval(
        self,
        proposal: ActionProposal,
        revoking_user_id: str,
        reason: str = "User revoked authorization",
    ) -> ActionProposal:
        """Revoke a previously granted approval token."""
        if proposal.approval_status == ApprovalStatus.CONSUMED:
            raise ValueError("Cannot revoke an approval that has already been executed/consumed.")

        proposal.approval_status = ApprovalStatus.REVOKED
        proposal.decision_reason = reason
        self.audit.record_event(
            action=AuditAction.APPROVAL_REVOKED,
            reason_code="APPROVAL_EXPLICITLY_REVOKED",
            correlation_id=proposal.proposal_id,
            session_id=proposal.session_id,
            user_id=revoking_user_id,
            details={"proposal_id": proposal.proposal_id, "reason": reason},
        )
        return proposal

    def verify_and_consume_approval(
        self,
        proposal: ActionProposal,
        session_id: str,
        token: str,
        expected_action_type: str,
        expected_target: str,
        expected_parameters: Dict[str, Any],
    ) -> None:
        """Verify that an approval token is valid, unexpired, matches action, and consume it."""
        # 1. Verify session match (no cross-session approval reuse)
        if proposal.session_id != session_id:
            self.audit.record_event(
                action=AuditAction.ERROR,
                reason_code="CROSS_SESSION_ATTEMPT",
                correlation_id=proposal.proposal_id,
                session_id=session_id,
                details={"proposal_session": proposal.session_id, "attempt_session": session_id},
            )
            raise ApprovalMismatchError("Approval token does not belong to this session.")

        # 2. Check token match
        if not proposal.approval_token or proposal.approval_token != token:
            self.audit.record_event(
                action=AuditAction.ERROR,
                reason_code="INVALID_TOKEN",
                correlation_id=proposal.proposal_id,
                session_id=session_id,
            )
            raise ApprovalMismatchError("Invalid approval token.")

        # 3. Check replay / consumed
        if proposal.approval_status == ApprovalStatus.CONSUMED:
            self.audit.record_event(
                action=AuditAction.REPLAY_ATTEMPT_BLOCKED,
                reason_code="APPROVAL_ALREADY_CONSUMED",
                correlation_id=proposal.proposal_id,
                session_id=session_id,
            )
            raise ApprovalReplayError("Replay blocked: This approval token has already been consumed.")

        # 4. Check revoked
        if proposal.approval_status == ApprovalStatus.REVOKED:
            self.audit.record_event(
                action=AuditAction.ERROR,
                reason_code="TOKEN_REVOKED",
                correlation_id=proposal.proposal_id,
                session_id=session_id,
            )
            raise ApprovalRevokedError("Approval token was revoked.")

        # 5. Check expired
        now = datetime.now(timezone.utc)
        expiry_dt = datetime.fromisoformat(proposal.valid_until)
        if now >= expiry_dt:
            proposal.approval_status = ApprovalStatus.EXPIRED
            self.audit.record_event(
                action=AuditAction.APPROVAL_EXPIRED,
                reason_code="TOKEN_EXPIRED_AT_EXECUTION",
                correlation_id=proposal.proposal_id,
                session_id=session_id,
            )
            raise ApprovalExpiredError("Approval token has expired.")

        # 6. Check approved status
        if proposal.approval_status != ApprovalStatus.APPROVED:
            raise ValueError(f"Proposal is not approved (status: {proposal.approval_status.value})")

        # 7. Check action hash match (approval cannot authorize different action)
        current_hash = self.proposal_hash(proposal,action_type=expected_action_type,target=expected_target,parameters=expected_parameters)
        if current_hash != proposal.action_hash:
            self.audit.record_event(
                action=AuditAction.ERROR,
                reason_code="ACTION_HASH_MISMATCH",
                correlation_id=proposal.proposal_id,
                session_id=session_id,
                details={"proposal_hash": proposal.action_hash, "execution_hash": current_hash},
            )
            raise ApprovalMismatchError("Action parameters do not match approved proposal hash.")

        # The database is authoritative even when the caller retained an older read.
        with self.audit.connection(write=True) as db:
            if not self.audit.verify_integrity().is_valid:
                raise ApprovalMismatchError('Audit chain is not trusted')
            row=db.execute('SELECT * FROM supervised_proposals WHERE proposal_id=?',(proposal.proposal_id,)).fetchone()
            if row is None:raise ApprovalMismatchError('No durable approval exists')
            if row['approval_status']=='CONSUMED':raise ApprovalReplayError('Approval already consumed')
            if row['approval_status']=='REVOKED':raise ApprovalRevokedError('Approval was revoked')
            if row['approval_status']!='APPROVED' or row['approval_token']!=token or row['action_hash']!=current_hash:
                raise ApprovalMismatchError('Durable approval does not match this action')
            stored=ActionProposal(**{key:row[key] for key in ActionProposal.model_fields if key!='parameters'},parameters=json.loads(row['parameters_json']))
            if self.proposal_hash(stored)!=row['action_hash']:
                raise ApprovalMismatchError('Stored immutable action metadata changed')
            grant=db.execute("SELECT user_id,details_json FROM supervised_audit_journal WHERE action='APPROVAL_GRANTED' AND correlation_id=? AND session_id=? ORDER BY sequence_number DESC LIMIT 1",(proposal.proposal_id,session_id)).fetchone()
            details=json.loads(grant['details_json']) if grant else {}
            if details.get('action_hash')!=current_hash or details.get('token_sha256')!=hashlib.sha256(token.encode()).hexdigest():
                raise ApprovalMismatchError('No matching audited approval grant')
            session=db.execute('SELECT * FROM supervised_sessions WHERE session_id=?',(session_id,)).fetchone()
            if session is None or session['user_id']!=proposal.user_id or session['exercise_id']!=proposal.exercise_id or session['status']!='ACTIVE' or session['execution_mode']!='SIMULATION_ONLY' or datetime.fromisoformat(session['expires_at'])<=now:
                raise ApprovalMismatchError('Session is not active in simulation-only mode')
            if session['action_count']>=session['max_actions']:
                raise ApprovalMismatchError('Execution quota exceeded')
            from .exercises import get_exercise
            exercise=get_exercise(session['exercise_id'])
            allowed,reason=self.validate_target_scope(expected_target,exercise.scope,expected_parameters) if exercise else (False,'Missing exercise')
            if not allowed or expected_action_type not in exercise.allowed_action_types:
                raise ScopeViolationError(reason)
            now=datetime.now(timezone.utc)
            if now>=datetime.fromisoformat(stored.valid_until):
                raise ApprovalExpiredError('Approval expired before durable consumption')
            if now>=datetime.fromisoformat(session['expires_at']):
                raise ApprovalMismatchError('Session expired before durable consumption')
            db.execute("UPDATE supervised_proposals SET approval_status='CONSUMED' WHERE proposal_id=? AND approval_status='APPROVED'",(proposal.proposal_id,))
            db.execute('UPDATE supervised_sessions SET action_count=action_count+1 WHERE session_id=?',(session_id,))
            proposal.approval_status = ApprovalStatus.CONSUMED
            return {'approved_by_label':grant['user_id'],'action_hash':current_hash}

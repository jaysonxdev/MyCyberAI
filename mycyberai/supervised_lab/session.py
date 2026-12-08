"""Session coordinator for the Supervised Cybersecurity Lab (Phase 10A).

Coordinates:
- Session creation with defined exercise and target scope.
- State transitions: ACTIVE, PAUSED, CANCELLED, TERMINATED, EXPIRED.
- Action proposals, rate limiting, and maximum action bounds.
- Explicit approval workflows.
- Safe simulation invocation.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from .models import (
    LabSession,
    SessionStatus,
    ActionProposal,
    SimulationResult,
    RiskClassification,
    AuditAction,
)
from .exercises import get_exercise, get_all_exercises
from .progress import SupervisedLabStore
from .audit import AuditJournal
from .approval import ApprovalManager
from .simulator import SimulationEngine


from functools import wraps
from .transactions import database_connection, transaction_active


def atomic(method):
    @wraps(method)
    def run(self,*args,**kwargs):
        nested=transaction_active()
        try:
            with database_connection(self.store.db_path,self.store.connect,write=True):
                return method(self,*args,**kwargs)
        except Exception as error:
            if not nested:
                try:
                    session_id=kwargs.get('session_id',args[0] if args and method.__name__!='create_session' else None)
                    self.audit.record_event(action=AuditAction.ERROR,reason_code='OPERATION_REJECTED',
                        session_id=session_id,user_id=None,
                        details={'operation':method.__name__,'error_type':type(error).__name__,
                                 'reason':str(error),'actor_kind':'UNAUTHENTICATED_CALLER'})
                except Exception as audit_error:
                    error.add_note('Rejection could not be appended to the untrusted/unavailable audit: '+str(audit_error))
            raise
    return run


class SessionExpiredError(RuntimeError):
    """Raised when an operation is attempted on an expired lab session."""
    pass


class SessionTerminatedError(RuntimeError):
    """Raised when an operation is attempted on a cancelled or terminated session."""
    pass


class RateLimitExceededError(RuntimeError):
    """Raised when a user exceeds the action rate limit."""
    pass


class ActionLimitExceededError(RuntimeError):
    """Raised when a session reaches its maximum allowed actions."""
    pass


class LabSessionManager:
    """Manages the full lifecycle and authorization state of supervised lab sessions."""

    def __init__(
        self,
        store: Optional[SupervisedLabStore] = None,
        audit: Optional[AuditJournal] = None,
        approval_mgr: Optional[ApprovalManager] = None,
        simulator: Optional[SimulationEngine] = None,
    ):
        self.store = store or SupervisedLabStore()
        self.audit = audit or AuditJournal()
        self.approval_mgr = approval_mgr or ApprovalManager(self.audit)
        self.simulator = simulator or SimulationEngine(self.approval_mgr, self.audit)

    @atomic
    def create_session(
        self,
        exercise_id: str,
        user_id: str = "analyst-1",
        duration_minutes: int = 60,
    ) -> LabSession:
        """Create a new supervised lab session bound to a predefined exercise."""
        exercise = get_exercise(exercise_id)
        if not exercise:
            raise ValueError(f"Unknown exercise ID '{exercise_id}'")

        now = datetime.now(timezone.utc)
        expires_at = (now + timedelta(minutes=duration_minutes)).isoformat()
        session_id = f"lab-{secrets.token_hex(6)}"

        session = LabSession(
            session_id=session_id,
            user_id=user_id,
            exercise_id=exercise.exercise_id,
            exercise_title=exercise.title,
            status=SessionStatus.ACTIVE,
            execution_mode="SIMULATION_ONLY",
            scope=exercise.scope,
            created_at=now.isoformat(),
            expires_at=expires_at,
            updated_at=now.isoformat(),
            action_count=0,
            max_actions=50,
            rate_limit_per_minute=15,
        )

        self.store.save_session(session)

        self.audit.record_event(
            action=AuditAction.SESSION_CREATED,
            reason_code="SESSION_INITIALIZED",
            correlation_id=session_id,
            session_id=session_id,
            user_id=user_id,
            details={
                "exercise_id": exercise_id,
                "exercise_title": exercise.title,
                "expires_at": expires_at,
                "scope": exercise.scope.model_dump(),
            },
        )

        return session

    @atomic
    def get_session(self, session_id: str) -> Optional[LabSession]:
        """Fetch session and verify active expiration status."""
        session = self.store.get_session(session_id)
        if not session:
            return None

        # Check automated expiration
        now = datetime.now(timezone.utc)
        if session.status == SessionStatus.ACTIVE and now > datetime.fromisoformat(session.expires_at):
            session.status = SessionStatus.EXPIRED
            session.updated_at = now.isoformat()
            self.store.save_session(session)
            self.audit.record_event(
                action=AuditAction.SESSION_EXPIRED,
                reason_code="SESSION_TTL_REACHED",
                correlation_id=session_id,
                session_id=session_id,
                user_id=session.user_id,
            )

        return session

    @atomic
    def pause_session(self, session_id: str) -> LabSession:
        """Pause an active session."""
        session = self._require_active_session(session_id)
        session.status = SessionStatus.PAUSED
        session.updated_at = datetime.now(timezone.utc).isoformat()
        self.store.save_session(session)

        self.audit.record_event(
            action=AuditAction.SESSION_PAUSED,
            reason_code="USER_PAUSED",
            correlation_id=session_id,
            session_id=session_id,
            user_id=session.user_id,
        )
        return session

    @atomic
    def resume_session(self, session_id: str) -> LabSession:
        """Resume a paused session."""
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session '{session_id}' not found")
        if session.status != SessionStatus.PAUSED:
            raise ValueError(f"Cannot resume session with status '{session.status.value}'")

        session.status = SessionStatus.ACTIVE
        session.updated_at = datetime.now(timezone.utc).isoformat()
        self.store.save_session(session)

        self.audit.record_event(
            action=AuditAction.SESSION_RESUMED,
            reason_code="USER_RESUMED",
            correlation_id=session_id,
            session_id=session_id,
            user_id=session.user_id,
        )
        return session

    @atomic
    def cancel_session(self, session_id: str, reason: str = "User cancelled session") -> LabSession:
        """Cancel an ongoing session."""
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session '{session_id}' not found")

        session.status = SessionStatus.CANCELLED
        session.updated_at = datetime.now(timezone.utc).isoformat()
        self.store.save_session(session)

        self.audit.record_event(
            action=AuditAction.SESSION_CANCELLED,
            reason_code="USER_CANCELLED",
            correlation_id=session_id,
            session_id=session_id,
            user_id=session.user_id,
            details={"reason": reason},
        )
        return session

    @atomic
    def terminate_session(self, session_id: str, reason: str = "Administrator terminated session") -> LabSession:
        """Permanently terminate a session."""
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session '{session_id}' not found")

        session.status = SessionStatus.TERMINATED
        session.updated_at = datetime.now(timezone.utc).isoformat()
        self.store.save_session(session)

        self.audit.record_event(
            action=AuditAction.SESSION_TERMINATED,
            reason_code="TERMINATION_REQUESTED",
            correlation_id=session_id,
            session_id=session_id,
            user_id=session.user_id,
            details={"reason": reason},
        )
        return session

    @atomic
    def propose_action(
        self,
        session_id: str,
        action_type: str,
        title: str,
        command_preview: str,
        target: str,
        parameters: Dict[str, Any],
        risk_level: RiskClassification = RiskClassification.LOW,
        ttl_minutes: int = 10,
    ) -> ActionProposal:
        """Propose a practical action for review and explicit approval."""
        session = self._require_active_session(session_id)
        exercise = get_exercise(session.exercise_id)
        if not exercise:
            raise ValueError(f"Exercise '{session.exercise_id}' not found")

        # Check action quota
        if session.action_count >= session.max_actions:
            self.audit.record_event(
                action=AuditAction.ERROR,
                reason_code="ACTION_QUOTA_EXCEEDED",
                correlation_id=session_id,
                session_id=session_id,
                user_id=session.user_id,
            )
            raise ActionLimitExceededError(f"Session has reached maximum allowed actions ({session.max_actions})")

        proposal = self.approval_mgr.create_proposal(
            session=session,
            exercise=exercise,
            action_type=action_type,
            title=title,
            command_preview=command_preview,
            target=target,
            parameters=parameters,
            risk_level=risk_level,
            ttl_minutes=ttl_minutes,
        )

        session.active_proposal_id = proposal.proposal_id
        session.updated_at = datetime.now(timezone.utc).isoformat()
        self.store.save_session(session)
        self.store.save_proposal(proposal)

        return proposal

    @atomic
    def decide_proposal(
        self,
        session_id: str,
        proposal_id: str,
        deciding_user_id: str,
        approved: bool,
        reason: Optional[str] = None,
    ) -> ActionProposal:
        """Record human approval or denial for a proposed action."""
        session = self._require_active_session(session_id)
        proposal = self.store.get_proposal(proposal_id)
        if not proposal or proposal.session_id != session_id:
            raise ValueError(f"Proposal '{proposal_id}' not found in session '{session_id}'")

        updated_proposal = self.approval_mgr.record_decision(
            proposal=proposal,
            deciding_user_id=deciding_user_id,
            approved=approved,
            reason=reason,
        )

        self.store.save_proposal(updated_proposal)
        return updated_proposal

    @atomic
    def revoke_proposal(
        self,
        session_id: str,
        proposal_id: str,
        revoking_user_id: str,
        reason: str = "User revoked authorization",
    ) -> ActionProposal:
        """Revoke a previously granted approval."""
        session = self.get_session(session_id)
        proposal = self.store.get_proposal(proposal_id)
        if not proposal or proposal.session_id != session_id:
            raise ValueError(f"Proposal '{proposal_id}' not found in session '{session_id}'")

        revoked = self.approval_mgr.revoke_approval(
            proposal=proposal,
            revoking_user_id=revoking_user_id,
            reason=reason,
        )
        self.store.save_proposal(revoked)
        return revoked

    @atomic
    def execute_simulation(
        self,
        session_id: str,
        proposal_id: str,
        approval_token: str,
    ) -> SimulationResult:
        """Execute simulation for an approved proposal using the single-use token."""
        session = self._require_active_session(session_id)
        proposal = self.store.get_proposal(proposal_id)
        if not proposal or proposal.session_id != session_id:
            raise ValueError(f"Proposal '{proposal_id}' not found in session '{session_id}'")

        # Execute simulation (validates & consumes approval token)
        result = self.simulator.execute_simulation(
            session_id=session_id,
            proposal=proposal,
            approval_token=approval_token,
            action_type=proposal.action_type,
            target=proposal.target,
            parameters=proposal.parameters,
        )

        # Update session action count and proposal status in database
        session.action_count += 1
        session.active_proposal_id = None
        session.updated_at = datetime.now(timezone.utc).isoformat()

        self.store.save_session(session)
        self.store.save_proposal(proposal)
        self.store.save_simulation_result(result)

        return result

    def _require_active_session(self, session_id: str) -> LabSession:
        session = self.get_session(session_id)
        if not session:
            raise ValueError(f"Session '{session_id}' not found")
        if session.status == SessionStatus.EXPIRED:
            raise SessionExpiredError("Session has expired.")
        if session.status in (SessionStatus.CANCELLED, SessionStatus.TERMINATED):
            raise SessionTerminatedError(f"Session is {session.status.value.lower()}.")
        if session.status == SessionStatus.PAUSED:
            raise ValueError("Session is paused. Resume the session before performing actions.")
        return session

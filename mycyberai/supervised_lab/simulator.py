"""Deterministic offline simulation engine for Supervised Cybersecurity Lab (Phase 10C).

Safety Guarantees:
- Zero real host execution: No subprocesses, no OS shell, no SSH, no ADB, no sockets.
- Zero network interaction: All network outputs are generated from inert pre-recorded fixtures.
- Every output strictly begins with:
  [SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]
- Execution is ONLY permitted with a verified, unexpired, unconsumed approval token.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from .models import (
    ActionProposal,
    SimulationResult,
    AuditAction,
)
from .exercises import SIMULATED_FIXTURES, SIMULATION_BANNER
from .approval import ApprovalManager
from .audit import AuditJournal


class SimulatorExecutionError(RuntimeError):
    """Raised if simulation execution prerequisites are violated."""
    pass


class SimulationEngine:
    """Offline, deterministic simulator for supervised cybersecurity lab exercises."""

    def __init__(
        self,
        approval_manager: Optional[ApprovalManager] = None,
        audit_journal: Optional[AuditJournal] = None,
    ):
        self.audit = audit_journal or AuditJournal()
        self.approval_mgr = approval_manager or ApprovalManager(self.audit)

    def execute_simulation(
        self,
        session_id: str,
        proposal: ActionProposal,
        approval_token: str,
        action_type: str,
        target: str,
        parameters: Dict[str, Any],
    ) -> SimulationResult:
        with self.audit.connection(write=True):
            return self._execute_simulation(session_id,proposal,approval_token,action_type,target,parameters)

    def _execute_simulation(
        self,
        session_id: str,
        proposal: ActionProposal,
        approval_token: str,
        action_type: str,
        target: str,
        parameters: Dict[str, Any],
    ) -> SimulationResult:
        """Verify explicit approval token and produce safe synthetic simulation output."""
        # 1. Enforce fail-closed authorization check & consume single-use token
        receipt = self.approval_mgr.verify_and_consume_approval(
            proposal=proposal,
            session_id=session_id,
            token=approval_token,
            expected_action_type=action_type,
            expected_target=target,
            expected_parameters=parameters,
        )

        cmd = proposal.command_preview
        now = datetime.now(timezone.utc)
        execution_id = f"exec-{secrets.token_hex(8)}"

        # 2. Match command to predefined inert fixture
        fixture_output = SIMULATED_FIXTURES.get(cmd)
        if not fixture_output:
            # Fallback to deterministic generic simulated output with strict banner
            fixture_output = (
                f"{SIMULATION_BANNER}"
                f"[COMMAND] {cmd}\n"
                f"[TARGET] {target}\n"
                f"[STATUS] Simulation executed successfully in offline sandbox.\n"
                f"[OUTPUT] Standard output simulation completed for action '{action_type}'.\n"
            )

        result = SimulationResult(
            execution_id=execution_id,
            proposal_id=proposal.proposal_id,
            session_id=session_id,
            action_type=action_type,
            command_executed=cmd,
            status="SUCCESS",
            simulated_output=fixture_output,
            return_code=0,
            duration_ms=35,
            executed_at=now.isoformat(),
        )

        # 3. Log execution event in append-only audit journal
        self.audit.record_event(
            action=AuditAction.SIMULATION_EXECUTED,
            reason_code="SIMULATION_SUCCESS",
            correlation_id=proposal.proposal_id,
            session_id=session_id,
            user_id=None,
            details={
                "execution_id": execution_id,
                "actor_kind": "LOCAL_SIMULATION_ENGINE",
                "proposal_owner_label": proposal.user_id,
                "approval_actor_label": receipt["approved_by_label"],
                "action_hash": receipt["action_hash"],
                "command": cmd,
                "action_type": action_type,
                "target": target,
                "duration_ms": 35,
            },
        )

        return result

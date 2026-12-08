"""Isolated SQLite persistence store for Supervised Cybersecurity Lab (Phase 10).

Manages lab sessions, action proposals, and simulation outputs.
Uses WAL mode, foreign keys, and context managers to guarantee clean connection closure.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from typing import Any, Dict, List, Optional

from .transactions import database_connection

from .models import (
    LabSession,
    ActionProposal,
    SimulationResult,
    SessionStatus,
    RiskClassification,
    ApprovalStatus,
    TargetScope,
)


class SupervisedLabStore:
    """Thread-safe SQLite store for lab sessions, proposals, and simulation results."""

    def __init__(self, db_path: str = "data/supervised_lab.db"):
        self.db_path = db_path
        os.makedirs(os.path.dirname(self.db_path) or ".", exist_ok=True)
        self._init_db()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    @contextmanager
    def connection(self):
        with database_connection(self.db_path, self.connect) as conn:
            yield conn

    def _init_db(self) -> None:
        with self.connection() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS supervised_sessions (
                    session_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    exercise_id TEXT NOT NULL,
                    exercise_title TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    execution_mode TEXT NOT NULL DEFAULT 'SIMULATION_ONLY',
                    scope_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    action_count INTEGER NOT NULL DEFAULT 0,
                    max_actions INTEGER NOT NULL DEFAULT 50,
                    rate_limit_per_minute INTEGER NOT NULL DEFAULT 15,
                    active_proposal_id TEXT
                );

                CREATE TABLE IF NOT EXISTS supervised_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    exercise_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    command_preview TEXT NOT NULL,
                    target TEXT NOT NULL,
                    parameters_json TEXT NOT NULL,
                    action_hash TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    valid_until TEXT NOT NULL,
                    approval_status TEXT NOT NULL DEFAULT 'PENDING',
                    approval_token TEXT,
                    decision_reason TEXT,
                    decided_at TEXT,
                    FOREIGN KEY (session_id) REFERENCES supervised_sessions(session_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS supervised_simulations (
                    execution_id TEXT PRIMARY KEY,
                    proposal_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    command_executed TEXT NOT NULL,
                    status TEXT NOT NULL,
                    simulated_output TEXT NOT NULL,
                    return_code INTEGER NOT NULL DEFAULT 0,
                    duration_ms INTEGER NOT NULL DEFAULT 35,
                    executed_at TEXT NOT NULL,
                    FOREIGN KEY (proposal_id) REFERENCES supervised_proposals(proposal_id) ON DELETE CASCADE,
                    FOREIGN KEY (session_id) REFERENCES supervised_sessions(session_id) ON DELETE CASCADE
                );
                """
            )

    def save_session(self, session: LabSession) -> None:
        """Persist or update a lab session atomically."""
        with self.connection() as db:
            db.execute(
                """
                INSERT INTO supervised_sessions (
                    session_id, user_id, exercise_id, exercise_title,
                    status, execution_mode, scope_json, created_at,
                    expires_at, updated_at, action_count, max_actions,
                    rate_limit_per_minute, active_proposal_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    status=excluded.status,
                    updated_at=excluded.updated_at,
                    action_count=excluded.action_count,
                    active_proposal_id=excluded.active_proposal_id
                """,
                (
                    session.session_id,
                    session.user_id,
                    session.exercise_id,
                    session.exercise_title,
                    session.status.value,
                    session.execution_mode,
                    session.scope.model_dump_json(),
                    session.created_at,
                    session.expires_at,
                    session.updated_at,
                    session.action_count,
                    session.max_actions,
                    session.rate_limit_per_minute,
                    session.active_proposal_id,
                ),
            )

    def get_session(self, session_id: str) -> Optional[LabSession]:
        """Load session by session_id."""
        with self.connection() as db:
            cur = db.execute(
                "SELECT * FROM supervised_sessions WHERE session_id = ?",
                (session_id,),
            )
            row = cur.fetchone()
            if not row:
                return None

            scope_data = json.loads(row["scope_json"])
            return LabSession(
                session_id=row["session_id"],
                user_id=row["user_id"],
                exercise_id=row["exercise_id"],
                exercise_title=row["exercise_title"],
                status=SessionStatus(row["status"]),
                execution_mode=row["execution_mode"],
                scope=TargetScope(**scope_data),
                created_at=row["created_at"],
                expires_at=row["expires_at"],
                updated_at=row["updated_at"],
                action_count=row["action_count"],
                max_actions=row["max_actions"],
                rate_limit_per_minute=row["rate_limit_per_minute"],
                active_proposal_id=row["active_proposal_id"],
            )

    def save_proposal(self, proposal: ActionProposal) -> None:
        """Persist or update an action proposal."""
        with self.connection() as db:
            saved = db.execute(
                """
                INSERT INTO supervised_proposals (
                    proposal_id, session_id, user_id, exercise_id,
                    action_type, title, command_preview, target,
                    parameters_json, action_hash, risk_level, created_at,
                    valid_until, approval_status, approval_token, decision_reason, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(proposal_id) DO UPDATE SET
                    approval_status=excluded.approval_status,
                    approval_token=excluded.approval_token,
                    decision_reason=excluded.decision_reason,
                    decided_at=excluded.decided_at
                WHERE supervised_proposals.approval_status=excluded.approval_status
                   OR supervised_proposals.approval_status='PENDING'
                   OR (supervised_proposals.approval_status='APPROVED' AND excluded.approval_status IN ('REVOKED','EXPIRED','CONSUMED'))
                """,
                (
                    proposal.proposal_id,
                    proposal.session_id,
                    proposal.user_id,
                    proposal.exercise_id,
                    proposal.action_type,
                    proposal.title,
                    proposal.command_preview,
                    proposal.target,
                    json.dumps(proposal.parameters),
                    proposal.action_hash,
                    proposal.risk_level.value,
                    proposal.created_at,
                    proposal.valid_until,
                    proposal.approval_status.value,
                    proposal.approval_token,
                    proposal.decision_reason,
                    proposal.decided_at,
                ),
            )

        if saved.rowcount != 1:
            raise ValueError("Cannot restore a terminal approval decision")

    def get_proposal(self, proposal_id: str) -> Optional[ActionProposal]:
        """Fetch proposal by proposal_id."""
        with self.connection() as db:
            cur = db.execute(
                "SELECT * FROM supervised_proposals WHERE proposal_id = ?",
                (proposal_id,),
            )
            row = cur.fetchone()
            if not row:
                return None

            return ActionProposal(
                proposal_id=row["proposal_id"],
                session_id=row["session_id"],
                user_id=row["user_id"],
                exercise_id=row["exercise_id"],
                action_type=row["action_type"],
                title=row["title"],
                command_preview=row["command_preview"],
                target=row["target"],
                parameters=json.loads(row["parameters_json"]),
                action_hash=row["action_hash"],
                risk_level=RiskClassification(row["risk_level"]),
                created_at=row["created_at"],
                valid_until=row["valid_until"],
                approval_status=ApprovalStatus(row["approval_status"]),
                approval_token=row["approval_token"],
                decision_reason=row["decision_reason"],
                decided_at=row["decided_at"],
            )

    def save_simulation_result(self, result: SimulationResult) -> None:
        """Persist simulation execution result."""
        with self.connection() as db:
            db.execute(
                """
                INSERT INTO supervised_simulations (
                    execution_id, proposal_id, session_id, action_type,
                    command_executed, status, simulated_output, return_code,
                    duration_ms, executed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(execution_id) DO NOTHING
                """,
                (
                    result.execution_id,
                    result.proposal_id,
                    result.session_id,
                    result.action_type,
                    result.command_executed,
                    result.status,
                    result.simulated_output,
                    result.return_code,
                    result.duration_ms,
                    result.executed_at,
                ),
            )

    def get_session_simulations(self, session_id: str) -> List[SimulationResult]:
        """Retrieve all simulations for a given session."""
        with self.connection() as db:
            cur = db.execute(
                "SELECT * FROM supervised_simulations WHERE session_id = ? ORDER BY executed_at ASC",
                (session_id,),
            )
            results = []
            for row in cur.fetchall():
                results.append(
                    SimulationResult(
                        execution_id=row["execution_id"],
                        proposal_id=row["proposal_id"],
                        session_id=row["session_id"],
                        action_type=row["action_type"],
                        command_executed=row["command_executed"],
                        status=row["status"],
                        simulated_output=row["simulated_output"],
                        return_code=row["return_code"],
                        duration_ms=row["duration_ms"],
                        executed_at=row["executed_at"],
                    )
                )
            return results

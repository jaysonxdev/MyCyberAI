"""Isolated SQLite persistence store for the Cybersecurity Investigation Lab (Phase 9E).

Maintains all investigation sessions, evidence collections, findings, evaluations,
and final generated incident reports completely isolated from production databases.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager, nullcontext
from typing import Any, Dict, List, Optional
from .models import (
    InvestigationSessionState,
    InvestigationFinding,
    StepEvaluation,
    InvestigationReport,
)


class InvestigationProgressStore:
    """Thread-safe SQLite store for investigation sessions and reports."""

    def __init__(self, db_path: str = "data/investigation_lab.db"):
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
        conn = self.connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self.connection() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS investigation_sessions (
                    session_id TEXT PRIMARY KEY,
                    scenario_id TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'in_progress',
                    current_step_id TEXT NOT NULL,
                    step_index INTEGER NOT NULL DEFAULT 0,
                    total_steps INTEGER NOT NULL DEFAULT 5,
                    simplification_level INTEGER NOT NULL DEFAULT 0,
                    in_side_question INTEGER NOT NULL DEFAULT 0,
                    bookmarked_step_id TEXT,
                    confusion_count INTEGER NOT NULL DEFAULT 0,
                    interaction_count INTEGER NOT NULL DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS investigation_evidence (
                    session_id TEXT NOT NULL,
                    artifact_id TEXT NOT NULL,
                    notes TEXT,
                    inspected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (session_id, artifact_id),
                    FOREIGN KEY (session_id) REFERENCES investigation_sessions(session_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS investigation_findings (
                    session_id TEXT NOT NULL,
                    step_id TEXT NOT NULL,
                    selected_hypothesis_id TEXT,
                    claim_text TEXT,
                    cited_evidence_ids TEXT, -- JSON array
                    containment_selection TEXT,
                    defensive_recommendation TEXT,
                    score_percent REAL,
                    is_passing INTEGER,
                    evaluation_json TEXT, -- Serialized StepEvaluation
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (session_id, step_id),
                    FOREIGN KEY (session_id) REFERENCES investigation_sessions(session_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS investigation_reports (
                    report_id TEXT PRIMARY KEY,
                    session_id TEXT UNIQUE NOT NULL,
                    scenario_id TEXT NOT NULL,
                    scenario_title TEXT NOT NULL,
                    executive_summary TEXT,
                    incident_timeline TEXT, -- JSON array
                    root_cause_analysis TEXT,
                    evidence_citations TEXT, -- JSON array
                    containment_actions TEXT, -- JSON array
                    defensive_recommendations TEXT, -- JSON array
                    overall_score_percent REAL,
                    investigation_grade TEXT,
                    investigator_notes TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (session_id) REFERENCES investigation_sessions(session_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS investigation_confusion_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    step_id TEXT,
                    level INTEGER,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                """
            )

            db.execute("BEGIN IMMEDIATE")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(investigation_sessions)")}
            if "revision" not in columns:
                db.execute("ALTER TABLE investigation_sessions ADD COLUMN revision INTEGER NOT NULL DEFAULT 0")

    def save_session(self, state: InvestigationSessionState) -> None:
        """Persist or update an investigation session state atomically."""
        with self.connection() as db:
            saved = db.execute(
                """
                INSERT INTO investigation_sessions (
                    session_id, scenario_id, status, current_step_id,
                    step_index, total_steps, simplification_level,
                    in_side_question, bookmarked_step_id, confusion_count,
                    interaction_count, revision, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(session_id) DO UPDATE SET
                    scenario_id=excluded.scenario_id,
                    status=excluded.status,
                    current_step_id=excluded.current_step_id,
                    step_index=excluded.step_index,
                    total_steps=excluded.total_steps,
                    simplification_level=excluded.simplification_level,
                    in_side_question=excluded.in_side_question,
                    bookmarked_step_id=excluded.bookmarked_step_id,
                    confusion_count=excluded.confusion_count,
                    interaction_count=excluded.interaction_count,
                    revision=excluded.revision,
                    updated_at=CURRENT_TIMESTAMP
                WHERE investigation_sessions.revision=?
                """,
                (
                    state.session_id,
                    state.scenario_id,
                    state.status,
                    state.current_step_id,
                    state.step_index,
                    state.total_steps,
                    state.simplification_level,
                    1 if state.in_side_question else 0,
                    state.bookmarked_step_id,
                    state.confusion_count,
                    state.interaction_count,
                    state.revision + 1,
                    state.revision,
                ),
            )
            if saved.rowcount != 1:
                raise ValueError("Investigation session changed during this request; reload before retrying.")

            # The session is an authoritative snapshot, including explicit clears.
            for table, column, keys in (
                ("investigation_evidence", "artifact_id", state.collected_evidence_ids),
                ("investigation_findings", "step_id", list(state.submitted_findings)),
            ):
                placeholders = ",".join("?" for _ in keys)
                keep = f" AND {column} NOT IN ({placeholders})" if keys else ""
                db.execute(f"DELETE FROM {table} WHERE session_id=?{keep}", [state.session_id, *keys])
            db.execute("DELETE FROM investigation_reports WHERE session_id=?", (state.session_id,))
            if state.report is not None:
                self.save_report(state.report, connection=db)

            # Persist collected evidence
            for art_id in state.collected_evidence_ids:
                notes = state.evidence_notes.get(art_id, "")
                db.execute(
                    """
                    INSERT INTO investigation_evidence (session_id, artifact_id, notes)
                    VALUES (?, ?, ?)
                    ON CONFLICT(session_id, artifact_id) DO UPDATE SET notes=excluded.notes
                    """,
                    (state.session_id, art_id, notes),
                )

            # Persist findings & evaluations
            for step_id, finding in state.submitted_findings.items():
                eval_obj = state.step_evaluations.get(step_id)
                eval_json = eval_obj.model_dump_json() if eval_obj else "{}"
                score = eval_obj.score_percent if eval_obj else 0.0
                passing = 1 if (eval_obj and eval_obj.is_passing) else 0

                db.execute(
                    """
                    INSERT INTO investigation_findings (
                        session_id, step_id, selected_hypothesis_id, claim_text,
                        cited_evidence_ids, containment_selection, defensive_recommendation,
                        score_percent, is_passing, evaluation_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(session_id, step_id) DO UPDATE SET
                        selected_hypothesis_id=excluded.selected_hypothesis_id,
                        claim_text=excluded.claim_text,
                        cited_evidence_ids=excluded.cited_evidence_ids,
                        containment_selection=excluded.containment_selection,
                        defensive_recommendation=excluded.defensive_recommendation,
                        score_percent=excluded.score_percent,
                        is_passing=excluded.is_passing,
                        evaluation_json=excluded.evaluation_json
                    """,
                    (
                        state.session_id,
                        step_id,
                        finding.selected_hypothesis_id,
                        finding.claim_text,
                        json.dumps(finding.cited_evidence_ids),
                        finding.containment_selection,
                        finding.defensive_recommendation,
                        score,
                        passing,
                        eval_json,
                    ),
                )

        state.revision += 1

    def load_session(self, session_id: str) -> Optional[InvestigationSessionState]:
        """Load session state by session_id."""
        with self.connection() as db:
            db.execute("BEGIN")
            cur = db.execute(
                "SELECT * FROM investigation_sessions WHERE session_id = ?",
                (session_id,),
            )
            row = cur.fetchone()
            if not row:
                return None

            # Load evidence
            e_cur = db.execute(
                "SELECT artifact_id, notes FROM investigation_evidence WHERE session_id = ?",
                (session_id,),
            )
            evidence_ids = []
            evidence_notes = {}
            for e_row in e_cur.fetchall():
                evidence_ids.append(e_row["artifact_id"])
                if e_row["notes"]:
                    evidence_notes[e_row["artifact_id"]] = e_row["notes"]

            # Load findings & evaluations
            f_cur = db.execute(
                "SELECT * FROM investigation_findings WHERE session_id = ?",
                (session_id,),
            )
            findings = {}
            evaluations = {}
            for f_row in f_cur.fetchall():
                step_id = f_row["step_id"]
                c_ids = json.loads(f_row["cited_evidence_ids"] or "[]")
                finding = InvestigationFinding(
                    step_id=step_id,
                    selected_hypothesis_id=f_row["selected_hypothesis_id"],
                    claim_text=f_row["claim_text"] or "",
                    cited_evidence_ids=c_ids,
                    containment_selection=f_row["containment_selection"],
                    defensive_recommendation=f_row["defensive_recommendation"],
                )
                findings[step_id] = finding

                eval_json = f_row["evaluation_json"]
                if eval_json and eval_json != "{}":
                    try:
                        eval_data = json.loads(eval_json)
                        evaluations[step_id] = StepEvaluation(**eval_data)
                    except Exception:
                        pass

            # Load report if completed
            report = self.get_report(session_id, connection=db)

            return InvestigationSessionState(
                session_id=row["session_id"],
                scenario_id=row["scenario_id"],
                revision=row["revision"],
                status=row["status"],
                current_step_id=row["current_step_id"],
                step_index=row["step_index"],
                total_steps=row["total_steps"],
                collected_evidence_ids=evidence_ids,
                evidence_notes=evidence_notes,
                submitted_findings=findings,
                step_evaluations=evaluations,
                simplification_level=row["simplification_level"],
                in_side_question=bool(row["in_side_question"]),
                bookmarked_step_id=row["bookmarked_step_id"],
                confusion_count=row["confusion_count"],
                interaction_count=row["interaction_count"],
                report=report,
                created_at=row["created_at"],
                updated_at=row["updated_at"],
            )

    def record_evidence_inspection(self, session_id: str, artifact_id: str, notes: str = "") -> None:
        """Mark an evidence item as inspected with optional analyst notes."""
        with self.connection() as db:
            db.execute(
                """
                INSERT INTO investigation_evidence (session_id, artifact_id, notes)
                VALUES (?, ?, ?)
                ON CONFLICT(session_id, artifact_id) DO UPDATE SET notes=excluded.notes
                """,
                (session_id, artifact_id, notes),
            )

    def save_report(self, report: InvestigationReport, *, connection=None) -> None:
        """Save a generated investigation report."""
        with (nullcontext(connection) if connection is not None else self.connection()) as db:
            db.execute(
                """
                INSERT INTO investigation_reports (
                    report_id, session_id, scenario_id, scenario_title,
                    executive_summary, incident_timeline, root_cause_analysis,
                    evidence_citations, containment_actions, defensive_recommendations,
                    overall_score_percent, investigation_grade, investigator_notes,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(report_id) DO UPDATE SET
                    executive_summary=excluded.executive_summary,
                    incident_timeline=excluded.incident_timeline,
                    root_cause_analysis=excluded.root_cause_analysis,
                    evidence_citations=excluded.evidence_citations,
                    containment_actions=excluded.containment_actions,
                    defensive_recommendations=excluded.defensive_recommendations,
                    overall_score_percent=excluded.overall_score_percent,
                    investigation_grade=excluded.investigation_grade,
                    investigator_notes=excluded.investigator_notes
                """,
                (
                    report.report_id,
                    report.session_id,
                    report.scenario_id,
                    report.scenario_title,
                    report.executive_summary,
                    json.dumps(report.incident_timeline),
                    report.root_cause_analysis,
                    json.dumps(report.evidence_citations),
                    json.dumps(report.containment_actions_taken),
                    json.dumps(report.defensive_recommendations),
                    report.overall_score_percent,
                    report.investigation_grade,
                    report.investigator_notes,
                    report.created_at,
                ),
            )

    def get_report(self, session_id: str, *, connection=None) -> Optional[InvestigationReport]:
        """Fetch report by session_id."""
        with (nullcontext(connection) if connection is not None else self.connection()) as db:
            cur = db.execute(
                "SELECT * FROM investigation_reports WHERE session_id = ?",
                (session_id,),
            )
            row = cur.fetchone()
            if not row:
                return None

            return InvestigationReport(
                report_id=row["report_id"],
                session_id=row["session_id"],
                scenario_id=row["scenario_id"],
                scenario_title=row["scenario_title"],
                created_at=row["created_at"],
                investigator_notes=row["investigator_notes"],
                executive_summary=row["executive_summary"],
                incident_timeline=json.loads(row["incident_timeline"] or "[]"),
                root_cause_analysis=row["root_cause_analysis"],
                evidence_citations=json.loads(row["evidence_citations"] or "[]"),
                containment_actions_taken=json.loads(row["containment_actions"] or "[]"),
                defensive_recommendations=json.loads(row["defensive_recommendations"] or "[]"),
                overall_score_percent=row["overall_score_percent"],
                investigation_grade=row["investigation_grade"],
            )

    def record_confusion(self, session_id: str, step_id: str, level: int) -> None:
        """Log confusion event telemetry."""
        with self.connection() as db:
            db.execute(
                "INSERT INTO investigation_confusion_log (session_id, step_id, level) VALUES (?, ?, ?)",
                (session_id, step_id, level),
            )

    def list_sessions(self, limit: int = 50) -> List[Dict[str, Any]]:
        """List recent investigation sessions."""
        with self.connection() as db:
            cur = db.execute(
                "SELECT session_id, scenario_id, status, current_step_id, step_index, updated_at FROM investigation_sessions ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

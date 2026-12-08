"""Persistent learning progress tracking for the Kali Learning Academy (Phase 8D).

Tracks completed lessons, quiz scores, demonstrated competencies, and confusion
history using isolated SQLite schemas with automatic migration and zero production database corruption.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from pydantic import BaseModel, Field

from .curriculum import list_all_lessons, get_lesson


class CompletedLessonRecord(BaseModel):
    lesson_id: str
    difficulty: str
    score: float
    completed_at: str


class QuizAttemptRecord(BaseModel):
    id: int
    lesson_id: str
    score_percent: float
    passed: bool
    attempted_at: str
    details: Dict[str, Any] = Field(default_factory=dict)


class CompetencyRecord(BaseModel):
    competency_id: str
    source_lesson: str
    demonstrated_at: str


class ProgressSummary(BaseModel):
    total_lessons_in_curriculum: int
    completed_lessons_count: int
    completion_percentage: float
    quizzes_passed_count: int
    earned_competencies_count: int
    total_confusion_events: int
    current_difficulty: str
    recommended_lessons: List[str]


class AcademyProgressStore:
    """Isolated persistent storage for Academy learning progress."""

    def __init__(self, db_path: str):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.initialize_schema()

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.db_path, timeout=10.0)) as conn, conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            yield conn

    def initialize_schema(self) -> None:
        """Create isolated Academy progress tables idempotently."""
        with self.connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;

                CREATE TABLE IF NOT EXISTS academy_lessons_completed (
                    lesson_id TEXT PRIMARY KEY,
                    difficulty TEXT NOT NULL DEFAULT 'beginner',
                    score REAL NOT NULL DEFAULT 100.0,
                    completed_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS academy_quiz_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    lesson_id TEXT NOT NULL,
                    score_percent REAL NOT NULL,
                    passed INTEGER NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    attempted_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS academy_competencies (
                    competency_id TEXT PRIMARY KEY,
                    source_lesson TEXT NOT NULL,
                    demonstrated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS academy_confusion_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    lesson_id TEXT NOT NULL,
                    simplification_index INTEGER NOT NULL,
                    logged_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS academy_lab_completions (
                    fixture_id TEXT PRIMARY KEY,
                    score_percent REAL NOT NULL,
                    passed INTEGER NOT NULL,
                    completed_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS academy_preferences (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
            """)

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def record_lesson_completion(self, lesson_id: str, difficulty: str = "beginner", score: float = 100.0) -> None:
        """Record or update completed lesson status."""
        now = self._now()
        with self.connect() as db:
            db.execute(
                """
                INSERT INTO academy_lessons_completed (lesson_id, difficulty, score, completed_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(lesson_id) DO UPDATE SET
                    difficulty=excluded.difficulty,
                    score=MAX(academy_lessons_completed.score, excluded.score),
                    completed_at=excluded.completed_at
                """,
                (lesson_id, difficulty, float(score), now),
            )

    def record_quiz_attempt(self, lesson_id: str, score_percent: float, passed: bool, details: Dict[str, Any]) -> int:
        """Record a graded quiz attempt and award competencies if passed."""
        now = self._now()
        details_str = json.dumps(details)
        with self.connect() as db:
            cur = db.execute(
                """
                INSERT INTO academy_quiz_attempts (lesson_id, score_percent, passed, details_json, attempted_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (lesson_id, float(score_percent), 1 if passed else 0, details_str, now),
            )
            attempt_id = cur.lastrowid or 0

            # Award competencies
            if passed:
                for tag in details.get("earned_competencies", []):
                    db.execute(
                        """
                        INSERT INTO academy_competencies (competency_id, source_lesson, demonstrated_at)
                        VALUES (?, ?, ?)
                        ON CONFLICT(competency_id) DO UPDATE SET demonstrated_at=excluded.demonstrated_at
                        """,
                        (tag, lesson_id, now),
                    )
                # Mark lesson completed in the same atomic transaction
                db.execute(
                    """
                    INSERT INTO academy_lessons_completed (lesson_id, difficulty, score, completed_at)
                    VALUES (?, 'beginner', ?, ?)
                    ON CONFLICT(lesson_id) DO UPDATE SET
                        score=MAX(academy_lessons_completed.score, excluded.score),
                        completed_at=excluded.completed_at
                    """,
                    (lesson_id, float(score_percent), now),
                )

        return attempt_id

    def record_lab_completion(self, fixture_id: str, score_percent: float, passed: bool) -> None:
        """Record a completed simulated lab exercise."""
        now = self._now()
        with self.connect() as db:
            db.execute(
                """
                INSERT INTO academy_lab_completions (fixture_id, score_percent, passed, completed_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(fixture_id) DO UPDATE SET
                    score_percent=MAX(academy_lab_completions.score_percent, excluded.score_percent),
                    passed=MAX(academy_lab_completions.passed, excluded.passed),
                    completed_at=excluded.completed_at
                """,
                (fixture_id, float(score_percent), 1 if passed else 0, now),
            )

    def record_confusion(self, lesson_id: str, simplification_index: int) -> None:
        """Record an instance of confusion ('x.x') for reteaching telemetry."""
        now = self._now()
        with self.connect() as db:
            db.execute(
                """
                INSERT INTO academy_confusion_history (lesson_id, simplification_index, logged_at)
                VALUES (?, ?, ?)
                """,
                (lesson_id, int(simplification_index), now),
            )

    def get_completed_lessons(self) -> Dict[str, CompletedLessonRecord]:
        """Return mapping of completed lesson IDs to their completion records."""
        with self.connect() as db:
            rows = db.execute("SELECT lesson_id, difficulty, score, completed_at FROM academy_lessons_completed").fetchall()
            return {
                r["lesson_id"]: CompletedLessonRecord(
                    lesson_id=r["lesson_id"],
                    difficulty=r["difficulty"],
                    score=r["score"],
                    completed_at=r["completed_at"],
                )
                for r in rows
            }

    def get_earned_competencies(self) -> List[CompetencyRecord]:
        """Return list of all demonstrated competencies."""
        with self.connect() as db:
            rows = db.execute("SELECT competency_id, source_lesson, demonstrated_at FROM academy_competencies ORDER BY demonstrated_at ASC").fetchall()
            return [
                CompetencyRecord(
                    competency_id=r["competency_id"],
                    source_lesson=r["source_lesson"],
                    demonstrated_at=r["demonstrated_at"],
                )
                for r in rows
            ]

    def get_confusion_count(self, lesson_id: Optional[str] = None) -> int:
        """Get count of confusion events, optionally filtered by lesson."""
        with self.connect() as db:
            if lesson_id:
                row = db.execute("SELECT COUNT(*) AS cnt FROM academy_confusion_history WHERE lesson_id=?", (lesson_id,)).fetchone()
            else:
                row = db.execute("SELECT COUNT(*) AS cnt FROM academy_confusion_history").fetchone()
            return row["cnt"] if row else 0

    def get_recommended_lessons(self) -> List[str]:
        """Compute recommended next lessons based on prerequisites and completed lessons."""
        completed_ids = set(self.get_completed_lessons().keys())
        all_lessons = list_all_lessons()
        recommended = []

        for lesson in all_lessons:
            if lesson.id in completed_ids:
                continue
            # Check if all prerequisites are completed
            prereqs_met = all(p in completed_ids for p in lesson.prerequisites)
            if prereqs_met:
                recommended.append(lesson.id)

        # If nothing is unblocked (e.g. at start), recommend foundational lessons
        if not recommended and not completed_ids and all_lessons:
            recommended.append(all_lessons[0].id)

        return recommended

    def get_progress_summary(self) -> ProgressSummary:
        """Assemble comprehensive progress metrics."""
        completed = self.get_completed_lessons()
        all_lessons = list_all_lessons()
        total_lessons = len(all_lessons)
        comp_count = len(completed)
        pct = round((comp_count / total_lessons) * 100, 1) if total_lessons > 0 else 0.0

        with self.connect() as db:
            quiz_row = db.execute("SELECT COUNT(*) AS cnt FROM academy_quiz_attempts WHERE passed=1").fetchone()
            passed_quizzes = quiz_row["cnt"] if quiz_row else 0

            comp_row = db.execute("SELECT COUNT(*) AS cnt FROM academy_competencies").fetchone()
            total_competencies = comp_row["cnt"] if comp_row else 0

            conf_row = db.execute("SELECT COUNT(*) AS cnt FROM academy_confusion_history").fetchone()
            total_confusion = conf_row["cnt"] if conf_row else 0

            pref_row = db.execute("SELECT value FROM academy_preferences WHERE key='preferred_difficulty'").fetchone()
            current_diff = pref_row["value"] if pref_row else "beginner"

        return ProgressSummary(
            total_lessons_in_curriculum=total_lessons,
            completed_lessons_count=comp_count,
            completion_percentage=pct,
            quizzes_passed_count=passed_quizzes,
            earned_competencies_count=total_competencies,
            total_confusion_events=total_confusion,
            current_difficulty=current_diff,
            recommended_lessons=self.get_recommended_lessons(),
        )

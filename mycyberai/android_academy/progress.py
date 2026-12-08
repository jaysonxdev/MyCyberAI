"""SQLite Progress Tracking for Android Security Academy.

Persists module completion, quiz scores, APK analysis history, and simulated lab results.
Safely manages database connections via contextmanager.
"""

import os
import json
import sqlite3
import datetime
from contextlib import contextmanager
from typing import Dict, List, Optional, Any


DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "android_academy.db")


class ProgressStore:
    """Manages learner progress and analysis records in SQLite."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._init_db()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_db(self):
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("""CREATE TABLE IF NOT EXISTS android_tutor_context (
                user_id TEXT PRIMARY KEY, state_json TEXT NOT NULL
            )""")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS lesson_progress (
                    user_id TEXT,
                    lesson_id TEXT,
                    tier TEXT,
                    completed_at TEXT,
                    PRIMARY KEY (user_id, lesson_id)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS quiz_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id TEXT,
                    lesson_id TEXT,
                    question_id TEXT,
                    selected_index INTEGER,
                    is_correct INTEGER,
                    attempted_at TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS apk_analyses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    filename TEXT,
                    sha256 TEXT,
                    package_name TEXT,
                    findings_count INTEGER,
                    critical_count INTEGER,
                    high_count INTEGER,
                    medium_count INTEGER,
                    low_count INTEGER,
                    info_count INTEGER,
                    analyzed_at TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS lab_progress (
                    user_id TEXT,
                    lab_id TEXT,
                    passed INTEGER,
                    score INTEGER,
                    completed_at TEXT,
                    PRIMARY KEY (user_id, lab_id)
                )
            """)
            # Old automatic completions/keyword grades have no trustworthy assessment provenance.
            for table, column, default in (("lesson_progress", "completion_origin", "LEGACY_UNVERIFIED"),
                                           ("lab_progress", "assessment_version", "LEGACY_UNREVIEWED")):
                columns = {r[1] for r in conn.execute("PRAGMA table_info(" + table + ")")}
                if column not in columns:
                    conn.execute("ALTER TABLE " + table + " ADD COLUMN " + column + " TEXT NOT NULL DEFAULT '" + default + "'")

    def record_lesson_completion(self, user_id: str, lesson_id: str, tier: str = "beginner"):
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._conn() as conn:
            conn.execute("""
                INSERT INTO lesson_progress (user_id, lesson_id, tier, completed_at, completion_origin)
                VALUES (?, ?, ?, ?, 'EXPLICIT_READING')
                ON CONFLICT(user_id, lesson_id) DO UPDATE SET
                    tier = excluded.tier,
                    completion_origin = excluded.completion_origin,
                    completed_at = excluded.completed_at
            """, (user_id, lesson_id, tier, now))

    def record_quiz_attempt(self, user_id: str, lesson_id: str, question_id: str, selected_index: int, is_correct: bool):
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._conn() as conn:
            conn.execute("""
                INSERT INTO quiz_attempts (user_id, lesson_id, question_id, selected_index, is_correct, attempted_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (user_id, lesson_id, question_id, selected_index, 1 if is_correct else 0, now))

    def record_apk_analysis(self, report_dict: Dict[str, Any]):
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        counts = report_dict.get("summary_counts", {})
        with self._conn() as conn:
            conn.execute("""
                INSERT INTO apk_analyses (
                    filename, sha256, package_name, findings_count,
                    critical_count, high_count, medium_count, low_count, info_count, analyzed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                report_dict.get("filename", "unknown.apk"),
                report_dict.get("sha256_hash", ""),
                report_dict.get("package_name", ""),
                counts.get("total", 0),
                counts.get("CRITICAL", 0),
                counts.get("HIGH", 0),
                counts.get("MEDIUM", 0),
                counts.get("LOW", 0),
                counts.get("INFO", 0),
                now
            ))

    def record_lab_completion(self, user_id: str, lab_id: str, passed: bool, score: int):
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._conn() as conn:
            conn.execute("""
                INSERT INTO lab_progress (user_id, lab_id, passed, score, completed_at, assessment_version)
                VALUES (?, ?, ?, ?, ?, 'ANDROID_RUBRIC_V2')
                ON CONFLICT(user_id, lab_id) DO UPDATE SET
                    passed = excluded.passed,
                    assessment_version = excluded.assessment_version,
                    score = excluded.score,
                    completed_at = excluded.completed_at
            """, (user_id, lab_id, 1 if passed else 0, score, now))

    def get_user_progress(self, user_id: str) -> Dict[str, Any]:
        with self._conn() as conn:
            lessons = conn.execute("SELECT lesson_id, tier, completed_at, completion_origin FROM lesson_progress WHERE user_id = ?", (user_id,)).fetchall()
            quizzes = conn.execute("SELECT question_id, is_correct FROM quiz_attempts WHERE user_id = ?", (user_id,)).fetchall()
            labs = conn.execute("SELECT lab_id, passed, score, assessment_version FROM lab_progress WHERE user_id = ?", (user_id,)).fetchall()
            apk_count = conn.execute("SELECT COUNT(*) FROM apk_analyses").fetchone()[0]

        completed_lessons = [dict(r) for r in lessons if r["completion_origin"] == "EXPLICIT_READING"]
        legacy_lessons = [dict(r) for r in lessons if r["completion_origin"] != "EXPLICIT_READING"]
        legacy_labs = [dict(r) for r in labs if r["assessment_version"] != "ANDROID_RUBRIC_V2"]
        total_quizzes = len(quizzes)
        correct_quizzes = sum(1 for q in quizzes if q["is_correct"] == 1)
        passed_labs = [dict(r) for r in labs if r["passed"] == 1 and r["assessment_version"] == "ANDROID_RUBRIC_V2"]

        return {
            "user_id": user_id,
            "completed_lessons": completed_lessons,
            "legacy_completed_lessons": legacy_lessons,
            "legacy_lab_results": legacy_labs,
            "total_lessons_completed": len(completed_lessons),
            "quiz_stats": {
                "total_attempts": total_quizzes,
                "correct_answers": correct_quizzes,
                "accuracy_percent": round((correct_quizzes / total_quizzes * 100), 1) if total_quizzes > 0 else 0
            },
            "completed_labs": passed_labs,
            "total_labs_passed": len(passed_labs),
            "total_apks_analyzed": apk_count
        }

    @contextmanager
    def tutor_turn(self, user_id):
        """Serialize context transitions across app instances sharing this database."""
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT state_json FROM android_tutor_context WHERE user_id = ?", (user_id,)).fetchone()
            state = json.loads(row[0]) if row else {}
            yield state
            conn.execute("INSERT INTO android_tutor_context VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET state_json=excluded.state_json", (user_id, json.dumps(state)))

    def tutor_context(self, user_id):
        with self._conn() as conn:
            row = conn.execute("SELECT state_json FROM android_tutor_context WHERE user_id = ?", (user_id,)).fetchone()
        return json.loads(row[0]) if row else {}

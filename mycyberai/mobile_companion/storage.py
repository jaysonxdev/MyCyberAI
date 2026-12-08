"""Offline Local Storage & Profile Persistence Manager for Mobile Companion.

Supports:
- Safe progress updates and bookmark toggles.
- Cryptographically verified profile export / backup.
- Tamper detection and graceful corruption recovery.
- Zero credential / zero telemetry storage.
"""

import json
import sqlite3
import threading
from functools import wraps
from contextlib import closing, contextmanager
import hashlib
import datetime
from typing import Optional, Dict, Any, List
from .models import UserProfile, LessonProgress, LessonStatus, UserPreferences


def durable(method):
    @wraps(method)
    def call(self, *args, **kwargs):
        with self._lock:
            self._ensure_open()
            if self.db_path is None or self._active:
                return method(self, *args, **kwargs)
            with self._connection() as connection:
                connection.execute("BEGIN IMMEDIATE")
                self._profile = self._read(connection)
                self._active = True
                try:
                    result = method(self, *args, **kwargs)
                    text = self._validated(self._profile.model_dump_json()).model_dump_json()
                    connection.execute("UPDATE mobile_learning_profiles SET payload=?, checksum=?, revision=revision+1 WHERE profile_id=?",
                        (text, hashlib.sha256(text.encode()).hexdigest(), self.profile_id))
                    return result
                finally:
                    self._active = False
    return call


class MobileStorageManager:
    """Manages offline local profile state, exports, and integrity verification."""

    def __init__(self, initial_profile: Optional[UserProfile] = None, *, db_path=None, profile_id="local_companion_user"):
        self._lock = threading.RLock()
        self._active = False
        self._closed = False
        self.db_path = str(db_path) if db_path is not None else None
        self.profile_id = initial_profile.profile_id if initial_profile else profile_id
        self._profile = initial_profile or UserProfile(profile_id=self.profile_id)
        if self.db_path is not None:
            text = self._validated(self._profile.model_dump_json()).model_dump_json()
            with self._connection() as connection:
                connection.execute("CREATE TABLE IF NOT EXISTS mobile_learning_profiles (profile_id TEXT PRIMARY KEY, schema_version INTEGER NOT NULL, revision INTEGER NOT NULL, payload TEXT NOT NULL, checksum TEXT NOT NULL)")
                connection.execute("INSERT OR IGNORE INTO mobile_learning_profiles VALUES (?,1,0,?,?)",
                    (self.profile_id, text, hashlib.sha256(text.encode()).hexdigest()))

    def _ensure_open(self):
        if self._closed:
            raise RuntimeError("Mobile storage service is closed")

    @contextmanager
    def _connection(self):
        self._ensure_open()
        # Transaction exit commits/rolls back; outer owners close cursor then connection.
        with closing(sqlite3.connect(self.db_path, timeout=10)) as connection, connection, closing(connection.cursor()) as cursor:
            yield cursor

    def close(self):
        # Operations hold this same lock until their transient handles are closed.
        with self._lock:
            self._closed = True

    def __enter__(self):
        with self._lock:
            self._ensure_open()
        return self

    def __exit__(self, *error):
        self.close()

    def _validated(self, text):
        if len(text.encode()) > 1_000_000:
            raise ValueError("Mobile profile exceeds storage limit")
        raw = json.loads(text)
        if not isinstance(raw, dict) or set(raw) != set(UserProfile.model_fields):
            raise ValueError("Malformed mobile profile; existing data retained")
        if not isinstance(raw.get("progress_map"), dict) or not isinstance(raw.get("preferences"), dict) or set(raw["preferences"]) != set(UserPreferences.model_fields):
            raise ValueError("Malformed mobile profile fields")
        for progress in raw["progress_map"].values():
            if not isinstance(progress, dict) or set(progress) != set(LessonProgress.model_fields):
                raise ValueError("Malformed mobile lesson fields")
        profile = UserProfile.model_validate_json(text, strict=True)
        if profile.profile_id != self.profile_id:
            raise ValueError("Mobile profile identity mismatch")
        for key, progress in profile.progress_map.items():
            if key != progress.lesson_id or (progress.quiz_score_percent is not None and not 0 <= progress.quiz_score_percent <= 100):
                raise ValueError("Invalid mobile progress")
        return profile

    def _read(self, connection):
        row = connection.execute("SELECT schema_version,revision,payload,checksum FROM mobile_learning_profiles WHERE profile_id=?", (self.profile_id,)).fetchone()
        if row is None or row[0] != 1 or type(row[1]) is not int or row[1] < 0 or not isinstance(row[2], str) or hashlib.sha256(row[2].encode()).hexdigest() != row[3]:
            raise ValueError("Unsupported/corrupted mobile profile; existing data retained")
        return self._validated(row[2])

    @property
    def profile(self):
        with self._lock:
            self._ensure_open()
            if self.db_path is not None and not self._active:
                with self._connection() as connection:
                    return self._read(connection)
            return self._profile

    @profile.setter
    def profile(self, value):
        with self._lock:
            self._ensure_open()
            self._profile = value

    @durable
    def get_or_create_progress(self, lesson_id: str) -> LessonProgress:
        if lesson_id not in self.profile.progress_map:
            self.profile.progress_map[lesson_id] = LessonProgress(lesson_id=lesson_id)
        return self.profile.progress_map[lesson_id]

    @durable
    def update_progress(self, lesson_id, status, quiz_score_percent=None):
        if status not in {"in_progress", "completed"} or (quiz_score_percent is not None and (type(quiz_score_percent) is not int or not 0 <= quiz_score_percent <= 100)):
            raise ValueError("Invalid mobile progress update")
        if status == "in_progress":
            self.mark_lesson_started(lesson_id)
        else:
            self.mark_lesson_completed(lesson_id)
        if quiz_score_percent is not None:
            self.record_quiz_score(lesson_id, quiz_score_percent)
        return self.profile

    @durable
    def mark_lesson_started(self, lesson_id: str) -> None:
        prog = self.get_or_create_progress(lesson_id)
        if prog.status == LessonStatus.NOT_STARTED:
            prog.status = LessonStatus.IN_PROGRESS
        prog.last_accessed = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.profile.last_active_lesson_id = lesson_id
        self.profile.updated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    @durable
    def mark_lesson_completed(self, lesson_id: str) -> None:
        prog = self.get_or_create_progress(lesson_id)
        prog.status = LessonStatus.COMPLETED
        prog.last_accessed = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.profile.updated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    @durable
    def toggle_bookmark(self, lesson_id: str) -> bool:
        prog = self.get_or_create_progress(lesson_id)
        prog.is_bookmarked = not prog.is_bookmarked
        self.profile.updated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        return prog.is_bookmarked

    @durable
    def record_quiz_score(self, lesson_id: str, score_percent: int) -> None:
        if type(score_percent) is not int or not 0 <= score_percent <= 100:
            raise ValueError("Score outside 0..100")
        prog = self.get_or_create_progress(lesson_id)
        prog.quiz_score_percent = score_percent
        if score_percent >= 70:
            prog.status = LessonStatus.COMPLETED
        prog.last_accessed = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.profile.updated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    @durable
    def record_exercise_completed(self, exercise_id: str) -> None:
        if exercise_id not in self.profile.completed_exercise_ids:
            self.profile.completed_exercise_ids.append(exercise_id)
        self.profile.updated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    def get_bookmarked_lesson_ids(self) -> List[str]:
        return [k for k, v in self.profile.progress_map.items() if v.is_bookmarked]

    def get_resume_lesson_id(self) -> Optional[str]:
        return self.profile.last_active_lesson_id

    # ----------------------------------------------------
    # EXPORT, IMPORT & INTEGRITY VERIFICATION
    # ----------------------------------------------------

    def export_profile_bundle(self) -> str:
        payload_str = self.profile.model_dump_json()
        checksum = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

        bundle = {
            "format_version": "1.0.0",
            "exported_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "sha256_checksum": checksum,
            "payload": payload_str
        }
        return json.dumps(bundle)

    @durable
    def import_profile_bundle(self, bundle_json_str: str) -> bool:
        """Import profile bundle with schema and checksum verification."""
        try:
            bundle = json.loads(bundle_json_str)
            if bundle.get("format_version") != "1.0.0":
                return False

            payload_str = bundle.get("payload", "")
            expected_checksum = bundle.get("sha256_checksum", "")

            # Verify cryptographic integrity
            actual_checksum = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
            if actual_checksum != expected_checksum:
                return False

            raw_profile = json.loads(payload_str)
            self.profile = self._validated(json.dumps(raw_profile))
            return True
        except Exception:
            # Safe recovery from corrupted / tampered data
            return False

    @durable
    def reset_profile_safely(self) -> None:
        self.profile = UserProfile(
            profile_id=self.profile.profile_id,
            preferences=self.profile.preferences
        )

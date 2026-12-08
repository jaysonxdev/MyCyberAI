"""Academy Service Coordinator for the Kali Learning Academy (Phase 8).

Orchestrates curriculum access, adaptive tutor interactions, simulated labs,
and persistent progress recording.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from .curriculum import (
    CURRICULUM_PATHS,
    Lesson,
    LearningPath,
    get_learning_path,
    get_lesson,
    list_all_lessons,
    list_learning_paths,
)
from .adaptive import (
    AcademyAdaptiveTutor,
    AcademyTutorSession,
    QuizSubmission,
    QuizGradingResult,
)
from .labs import (
    LAB_FIXTURES,
    LabFixture,
    LabSubmission,
    LabEvaluationResult,
    get_lab_fixture,
    list_lab_fixtures,
    evaluate_lab_exercise,
)
from .progress import AcademyProgressStore, ProgressSummary


class AcademyService:
    """Central service coordinator for Kali Learning Academy operations."""

    def __init__(self, progress_store: AcademyProgressStore):
        self.progress_store = progress_store
        self._tutors: Dict[str, AcademyAdaptiveTutor] = {}

    def get_tutor(self, session_id: str) -> AcademyAdaptiveTutor:
        """Get or create an adaptive tutor session."""
        if session_id not in self._tutors:
            sess = AcademyTutorSession(session_id=session_id)
            self._tutors[session_id] = AcademyAdaptiveTutor(session=sess)
        return self._tutors[session_id]

    def list_paths(self) -> List[Dict[str, Any]]:
        """Return list of all learning paths with progress status."""
        paths = list_learning_paths()
        completed = self.progress_store.get_completed_lessons()

        for p in paths:
            path_lessons = p.get("lessons", [])
            total = len(path_lessons)
            done = sum(1 for l in path_lessons if l["id"] in completed)
            p["completed_count"] = done
            p["completion_percentage"] = round((done / total) * 100, 1) if total > 0 else 0.0

            for l in path_lessons:
                l["is_completed"] = l["id"] in completed
                if l["id"] in completed:
                    l["completion_score"] = completed[l["id"]].score

        return paths

    def get_path(self, path_id: str) -> Optional[Dict[str, Any]]:
        """Return full detail of a learning path."""
        p = get_learning_path(path_id)
        if not p:
            return None
        completed = self.progress_store.get_completed_lessons()
        data = p.model_dump()
        total = len(p.lessons)
        done = sum(1 for l in p.lessons if l.id in completed)
        data["completed_count"] = done
        data["completion_percentage"] = round((done / total) * 100, 1) if total > 0 else 0.0

        for l in data["lessons"]:
            lid = l["id"]
            l["is_completed"] = lid in completed
            l["can_start"] = all(prereq in completed for prereq in l.get("prerequisites", []))
            if lid in completed:
                l["completion_score"] = completed[lid].score

        return data

    def get_lesson(self, lesson_id: str, difficulty: str = "beginner") -> Optional[Dict[str, Any]]:
        """Return full detail of a lesson tailored to requested difficulty."""
        l = get_lesson(lesson_id)
        if not l:
            return None

        completed = self.progress_store.get_completed_lessons()
        diff = difficulty.lower()
        if diff not in ("beginner", "intermediate", "advanced"):
            diff = "beginner"

        data = l.model_dump()
        data["current_difficulty"] = diff
        data["is_completed"] = lesson_id in completed
        data["prerequisites_met"] = all(p in completed for p in l.prerequisites)

        # Selected active explanation based on requested depth
        if diff == "beginner":
            data["active_explanation"] = l.beginner_explanation
        elif diff == "intermediate":
            data["active_explanation"] = l.intermediate_explanation
        else:
            data["active_explanation"] = l.advanced_explanation

        # Associate lab fixture if present
        if l.lab_fixture_id:
            lab = get_lab_fixture(l.lab_fixture_id)
            if lab:
                data["lab_summary"] = {
                    "id": lab.id,
                    "title": lab.title,
                    "category": lab.category,
                    "checks_count": len(lab.checks),
                    "safety_label": lab.safety_label,
                }

        return data

    def process_tutor_turn(self, session_id: str, lesson_id: Optional[str], message: str) -> Dict[str, Any]:
        """Process adaptive chat turn within the Academy."""
        tutor = self.get_tutor(session_id)
        if lesson_id and lesson_id != tutor.session.active_lesson_id:
            # Explicit lesson selection starts a new bookmark/simplification scope.
            tutor.session.bookmarked_context = None
            tutor.session.in_side_question = False
            tutor.session.simplification_index = 0
            tutor.session.active_lesson_id = lesson_id

        res = tutor.handle_interaction(message)

        # Telemetry: record confusion
        if res.get("action") == "progressive_simplification" and tutor.session.active_lesson_id:
            self.progress_store.record_confusion(
                tutor.session.active_lesson_id,
                tutor.session.simplification_index,
            )

        return res

    def grade_quiz(self, session_id: str, submission: QuizSubmission) -> QuizGradingResult:
        """Grade a submitted quiz, record progress, and update tutor session."""
        tutor = self.get_tutor(session_id)
        result = tutor.grade_quiz(submission)

        # Record attempt persistently
        self.progress_store.record_quiz_attempt(
            lesson_id=submission.lesson_id,
            score_percent=result.score_percent,
            passed=result.passed,
            details=result.model_dump(),
        )

        return result

    def evaluate_lab(self, session_id: str, submission: LabSubmission) -> LabEvaluationResult:
        """Evaluate a simulated practice lab and record completion."""
        result = evaluate_lab_exercise(submission)

        # Record completion
        self.progress_store.record_lab_completion(
            fixture_id=submission.fixture_id,
            score_percent=result.score_percent,
            passed=result.passed,
        )

        return result

    def get_lab(self, fixture_id: str) -> Optional[LabFixture]:
        """Retrieve simulated lab fixture by ID."""
        return get_lab_fixture(fixture_id)

    def list_labs(self) -> List[Dict[str, Any]]:
        """Return list of all available lab fixtures."""
        return list_lab_fixtures()

    def get_progress(self) -> ProgressSummary:
        """Return comprehensive progress summary."""
        return self.progress_store.get_progress_summary()

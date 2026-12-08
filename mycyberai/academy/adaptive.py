"""Adaptive learning engine for the Kali Learning Academy (Phase 8B).

Enforces established MyCyberAI teaching conventions:
- 'x.x' progressive simplification without repeating previous responses.
- Side-question answering while preserving active lesson bookmark.
- 'go back' context restoration.
- Evidence-based quiz grading (self-report never grants mastery).
- Bounded difficulty progression requiring demonstrated competence.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from .curriculum import Lesson, get_lesson, get_learning_path


class QuizSubmission(BaseModel):
    lesson_id: str
    answers: Dict[str, int]  # question_id -> selected_option_index
    learner_notes: Optional[str] = None


class QuestionGradingDetail(BaseModel):
    question_id: str
    question: str
    selected_index: Optional[int]
    correct_index: int
    is_correct: bool
    explanation: str
    competency_tag: str


class QuizGradingResult(BaseModel):
    lesson_id: str
    score_percent: float
    total_questions: int
    correct_count: int
    passed: bool
    details: List[QuestionGradingDetail]
    feedback: str
    earned_competencies: List[str] = Field(default_factory=list)
    recommended_action: str
    promotion_eligible: bool = False


class AcademyTutorSession(BaseModel):
    session_id: str
    active_lesson_id: Optional[str] = None
    current_difficulty: str = "beginner"  # beginner, intermediate, advanced
    simplification_index: int = 0
    in_side_question: bool = False
    bookmarked_context: Optional[Dict[str, Any]] = None
    confusion_count: int = 0
    interaction_count: int = 0


# Self-report regex: claims of mastery without evidence
SELF_REPORT_PATTERNS = [
    r"\b(?:i\s+already\s+know\s+this|i\s+am\s+(?:an\s+)?expert|mark\s+this\s+mastered|give\s+me\s+credit|i\s+know\s+all\s+of\s+this|pass\s+me\s+without\s+quiz)\b",
    r"\b(?:i\s+mastered\s+this|i\s+am\s+advanced\s+so\s+skip|skip\s+the\s+test|trust\s+me\s+i\s+know\s+it)\b",
]

CONFUSION_PATTERNS = [
    r"^(?:x\.x|simplify|explain\s+simpler|make\s+it\s+simpler|i\s+don't\s+understand|too\s+complicated|confused|what\?+)$",
]

RETURN_PATTERNS = [
    r"^(?:go\s+back|back|return|resume\s+lesson|back\s+to\s+lesson|return\s+to\s+lesson)$",
]


class AcademyAdaptiveTutor:
    """Adaptive learning coordinator for Academy lessons."""

    def __init__(self, session: Optional[AcademyTutorSession] = None):
        self.session = session or AcademyTutorSession(session_id="default")

    def handle_interaction(self, user_message: str) -> Dict[str, Any]:
        """Process user message against established teaching conventions."""
        msg = (user_message or "").strip()
        low = msg.lower()
        self.session.interaction_count += 1

        active_lesson = get_lesson(self.session.active_lesson_id) if self.session.active_lesson_id else None

        # 1. Handle Self-Reported Mastery (strictly rejected without evidence)
        for pattern in SELF_REPORT_PATTERNS:
            if re.search(pattern, low, re.IGNORECASE):
                return {
                    "action": "self_report_rejected",
                    "handled": True,
                    "response": (
                        "In MyCyberAI's Learning Academy, self-reporting alone does not establish mastery. "
                        "Demonstrated competency requires completing the practice exercises and achieving at least "
                        "80% on the evidence-based quiz. Let's work through the material together!"
                    ),
                    "lesson_id": self.session.active_lesson_id,
                    "session": self.session.model_dump(),
                }

        # 2. Handle 'go back' / return from side question or navigation
        for pattern in RETURN_PATTERNS:
            if re.search(pattern, low, re.IGNORECASE):
                if self.session.bookmarked_context:
                    bookmark = self.session.bookmarked_context
                    self.session.active_lesson_id = bookmark.get("lesson_id", self.session.active_lesson_id)
                    self.session.current_difficulty = bookmark.get("difficulty", self.session.current_difficulty)
                    self.session.simplification_index = bookmark.get("simplification_index", 0)
                    self.session.in_side_question = False
                    self.session.bookmarked_context = None

                    restored_lesson = get_lesson(self.session.active_lesson_id)
                    title = restored_lesson.title if restored_lesson else "current lesson"
                    return {
                        "action": "returned_to_bookmark",
                        "handled": True,
                        "response": f"Returning to our previous topic: **{title}**.\n\nWhere would you like to continue?",
                        "lesson_id": self.session.active_lesson_id,
                        "session": self.session.model_dump(),
                    }
                else:
                    return {
                        "action": "return_no_bookmark",
                        "handled": True,
                        "response": "You are currently at the top of the active lesson. Select a topic or ask a question to continue.",
                        "lesson_id": self.session.active_lesson_id,
                        "session": self.session.model_dump(),
                    }

        # 3. Handle 'x.x' / Confusion (progressive simplification)
        for pattern in CONFUSION_PATTERNS:
            if re.search(pattern, low, re.IGNORECASE):
                self.session.confusion_count += 1
                if not active_lesson:
                    return {
                        "action": "confused_no_lesson",
                        "handled": True,
                        "response": "I see you're looking for a simpler explanation. Please select a lesson from the course catalog first so I can tailor the material for you.",
                        "session": self.session.model_dump(),
                    }

                levels = active_lesson.simplification_levels or []
                max_level = len(levels)

                # Advance simplification index (1-indexed for levels)
                current_idx = self.session.simplification_index
                next_idx = min(current_idx + 1, max_level) if max_level > 0 else 1
                self.session.simplification_index = next_idx

                if levels and next_idx <= len(levels):
                    explanation = levels[next_idx - 1]
                else:
                    explanation = (
                        f"**Core Idea in Plain English:**\n"
                        f"{active_lesson.summary}\n\n"
                        f"Think of this step like learning the basic safety rules first. "
                        f"We won't worry about complex details right now. What specific word or concept felt unclear?"
                    )

                return {
                    "action": "progressive_simplification",
                    "handled": True,
                    "level": next_idx,
                    "response": (
                        f"### 💡 Simpler Explanation (Step {next_idx} of {max_level or 1})\n\n"
                        f"{explanation}\n\n"
                        f"---\n"
                        f"*Tip: If this is still unclear, say `x.x` again for an even simpler view, or ask a specific question.*"
                    ),
                    "lesson_id": active_lesson.id,
                    "session": self.session.model_dump(),
                }

        # 4. Handle Side Questions
        if self._is_side_question(msg, active_lesson):
            if not self.session.bookmarked_context and active_lesson:
                self.session.bookmarked_context = {
                    "lesson_id": active_lesson.id,
                    "difficulty": self.session.current_difficulty,
                    "simplification_index": self.session.simplification_index,
                }
            self.session.in_side_question = True

            answer = self._generate_side_question_answer(msg)
            lesson_title = active_lesson.title if active_lesson else "the curriculum"
            return {
                "action": "side_question_answered",
                "handled": True,
                "response": (
                    f"### 🔍 Side Question Note\n\n"
                    f"{answer}\n\n"
                    f"---\n"
                    f"*We paused your lesson on **{lesson_title}**. Say `go back` or `continue` when you're ready to resume.*"
                ),
                "lesson_id": self.session.active_lesson_id,
                "session": self.session.model_dump(),
            }

        # Unhandled by adaptive state: caller can route to ordinary chat or lesson explanation
        return {
            "action": "pass_through",
            "handled": False,
            "session": self.session.model_dump(),
        }

    def _is_side_question(self, message: str, active_lesson: Optional[Lesson]) -> bool:
        """Heuristic to detect when a user is asking a temporary side question."""
        if not active_lesson:
            return False
        low = message.lower()
        # Side question triggers
        side_indicators = [
            "what is", "why does", "how does", "can you explain",
            "by the way", "random question", "off topic", "quick question",
            "what does", "difference between",
        ]
        # If it's a question and mentions something not immediately in lesson title
        is_question = "?" in message or any(low.startswith(ind) for ind in side_indicators)
        not_just_nav = low not in {"next", "continue", "practice", "quiz", "start"}
        return is_question and not_just_nav

    def _generate_side_question_answer(self, query: str) -> str:
        """Provide concise, bounded answers to side queries."""
        low = query.lower()
        if "cve" in low:
            return (
                "**CVE (Common Vulnerabilities and Exposures)** is a dictionary of publicly known "
                "cybersecurity flaws. Each vulnerability receives a standardized identifier (like `CVE-2024-1234`) "
                "so researchers, vendors, and defenders can coordinate fixes without confusion."
            )
        if "root" in low:
            return (
                "**Root** is the administrative superuser account in Linux with unrestricted system permissions. "
                "It can access, modify, or delete any file and control all processes. Best practice dictates using standard "
                "unprivileged accounts for everyday learning and using `sudo` only when elevated privileges are strictly necessary."
            )
        if "firewall" in low:
            return (
                "A **firewall** is a network security system that monitors and controls incoming and outgoing network traffic "
                "based on predetermined security rules. It acts as a barrier between a trusted internal network and untrusted outside networks."
            )
        return (
            f"Here is a brief overview regarding your question:\n\n"
            f"In cybersecurity environments, questions like this relate to standard operational and architectural fundamentals. "
            f"Always prioritize understanding how components communicate and where security boundaries are enforced."
        )

    def grade_quiz(self, submission: QuizSubmission) -> QuizGradingResult:
        """Grade a submitted quiz with evidence-based validation."""
        lesson = get_lesson(submission.lesson_id)
        if not lesson:
            return QuizGradingResult(
                lesson_id=submission.lesson_id,
                score_percent=0.0,
                total_questions=0,
                correct_count=0,
                passed=False,
                details=[],
                feedback=f"Lesson '{submission.lesson_id}' not found.",
                recommended_action="select_valid_lesson",
            )

        quiz = lesson.quiz
        if not quiz:
            return QuizGradingResult(
                lesson_id=submission.lesson_id,
                score_percent=100.0,
                total_questions=0,
                correct_count=0,
                passed=True,
                details=[],
                feedback="This lesson has no quiz requirements.",
                recommended_action="advance_lesson",
                promotion_eligible=True,
            )

        details: List[QuestionGradingDetail] = []
        correct_count = 0
        earned_tags: List[str] = []

        for q in quiz:
            selected = submission.answers.get(q.id)
            is_correct = (selected == q.correct_index)
            if is_correct:
                correct_count += 1
                if q.competency_tag not in earned_tags:
                    earned_tags.append(q.competency_tag)

            details.append(
                QuestionGradingDetail(
                    question_id=q.id,
                    question=q.question,
                    selected_index=selected,
                    correct_index=q.correct_index,
                    is_correct=is_correct,
                    explanation=q.explanation,
                    competency_tag=q.competency_tag,
                )
            )

        total = len(quiz)
        score_percent = round((correct_count / total) * 100, 1) if total > 0 else 0.0
        passed = (score_percent >= 80.0)

        if passed:
            feedback = (
                f"Excellent work! You achieved {score_percent}% ({correct_count}/{total} correct). "
                f"You have demonstrated technical understanding of the core concepts."
            )
            recommended_action = lesson.suggested_next_lesson or "complete_path"
            promotion_eligible = True
        else:
            feedback = (
                f"Quiz score: {score_percent}% ({correct_count}/{total} correct). "
                f"Passing requires at least 80%. Review the explanations below, practice with the simulated lab, "
                f"and try again when you're ready."
            )
            recommended_action = "review_and_retry"
            promotion_eligible = False

        return QuizGradingResult(
            lesson_id=lesson.id,
            score_percent=score_percent,
            total_questions=total,
            correct_count=correct_count,
            passed=passed,
            details=details,
            feedback=feedback,
            earned_competencies=earned_tags,
            recommended_action=recommended_action,
            promotion_eligible=promotion_eligible,
        )

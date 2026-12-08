"""Adaptive Pedagogical Tutor for Android Security Academy.

Features:
- Three-tier x.x simplification ladder (standard, simplified x.x, eli5 x.x.x)
- Side-question detection and graceful return to previous topic
- Rigorous comprehension checking (rejects unverified self-reports of mastery)
- Contextual advice and remediation guidance
"""

import re
from threading import RLock
from typing import Dict, Any, Optional
from .curriculum import get_lesson, get_all_lessons
from .models import Lesson, LessonTier


SIMPLIFY_PATTERNS = [
    r"x\.x\.x",
    r"eli5",
    r"explain like i(?:'m| am) 5",
    r"explain like i'm 5",
    r"for a 5 year old",
    r"x\.x",
    r"simplify",
    r"simpler",
    r"easier",
    r"break it down",
    r"dumb it down"
]

GO_BACK_PATTERNS = [
    r"go back",
    r"return to previous",
    r"back to original",
    r"resume lesson",
    r"previous topic"
]

SELF_REPORT_PATTERNS = [
    r"i already know this",
    r"i understand",
    r"i get it",
    r"i know all of this",
    r"i am an expert",
    r"skip this"
]


class AndroidAdaptiveTutor:
    """Provides adaptive pedagogical responses for learners."""

    def __init__(self, store=None):
        self.store = store
        self._lock = RLock()
        self.user_contexts: Dict[str, Dict[str, Any]] = {}

    def get_or_create_context(self, user_id: str) -> Dict[str, Any]:
        if user_id not in self.user_contexts:
            self.user_contexts[user_id] = {
                "active_lesson_id": "android_sandboxing",
                "active_tier": "beginner",
                "previous_topic": None,
                "in_side_question": False,
                "consecutive_simplifications": 0
            }
        return self.user_contexts[user_id]

    def process_message(self, user_id: str, message: str, current_lesson_id: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if self.store is None:
                return self._process_message(user_id, message, current_lesson_id)
            with self.store.tutor_turn(user_id) as saved:
                self.user_contexts.pop(user_id, None)
                if saved:
                    self.user_contexts[user_id] = saved
                result = self._process_message(user_id, message, current_lesson_id)
                ctx = self.get_or_create_context(user_id)
                messages = ctx.get("messages", [])
                messages.extend([{"role": "user", "text": message[:2000]}, {"role": "tutor", "text": result["text"][:32000]}])
                ctx["messages"] = messages[-32:]
                saved.update(ctx)
                return result

    def _process_message(self, user_id: str, message: str, current_lesson_id: Optional[str] = None) -> Dict[str, Any]:
        ctx = self.get_or_create_context(user_id)
        msg_clean = message.strip()
        msg_lower = msg_clean.lower()

        # Treat a changed UI lesson hint as selection, not a repeated stale root hint.
        if current_lesson_id and get_lesson(current_lesson_id) and current_lesson_id != ctx.get("client_lesson_id"):
            ctx["client_lesson_id"] = current_lesson_id
            ctx.update(active_lesson_id=current_lesson_id, previous_topic=None, in_side_question=False, consecutive_simplifications=0)

        lesson = get_lesson(ctx["active_lesson_id"]) or get_lesson("android_sandboxing")
        tier = lesson.tiers.get(ctx["active_tier"]) or list(lesson.tiers.values())[0]

        # 1. Check for "go back" / "resume" request
        for p in GO_BACK_PATTERNS:
            if re.search(p, msg_lower):
                if ctx["previous_topic"] and get_lesson(ctx["previous_topic"]):
                    prev_id = ctx["previous_topic"]
                    ctx["previous_topic"] = ctx["active_lesson_id"]
                    ctx["active_lesson_id"] = prev_id
                    ctx["in_side_question"] = False
                    ctx["consecutive_simplifications"] = 0
                    resumed_lesson = get_lesson(prev_id)
                    resumed_tier = resumed_lesson.tiers.get(ctx["active_tier"]) or list(resumed_lesson.tiers.values())[0]
                    return {
                        "action": "resume_topic",
                        "lesson_id": resumed_lesson.lesson_id,
                        "title": resumed_lesson.title,
                        "text": f"Returning to our previous topic: **{resumed_lesson.title}**.\n\n{resumed_tier.content}",
                        "summary": resumed_tier.standard_summary
                    }
                else:
                    ctx["in_side_question"] = False
                    return {
                        "action": "stay_topic",
                        "lesson_id": lesson.lesson_id,
                        "title": lesson.title,
                        "text": f"Resuming our study of **{lesson.title}**.\n\n{tier.content}",
                        "summary": tier.standard_summary
                    }

        # 2. Check for self-report of mastery ("I know this / skip")
        for p in SELF_REPORT_PATTERNS:
            if re.search(p, msg_lower):
                # Reject unverified self-report; present quick verification challenge
                quiz = lesson.quizzes[0] if lesson.quizzes else None
                quiz_prompt = f"\n\n**Quick Verification Challenge:**\n{quiz.prompt}\n" + "\n".join([f"- {opt}" for opt in quiz.options]) if quiz else ""
                return {
                    "action": "verify_comprehension",
                    "lesson_id": lesson.lesson_id,
                    "title": lesson.title,
                    "text": (
                        f"Great to hear that! To ensure genuine mastery of **{lesson.title}**, "
                        f"let's verify your technical understanding before advancing.{quiz_prompt}"
                    ),
                    "summary": "Mastery verification required before advancement."
                }

        # Finite authored ladder; once exhausted ask which part needs attention.
        if any(re.search(p, msg_lower) for p in SIMPLIFY_PATTERNS):
            count = ctx.get("consecutive_simplifications", 0)
            eli5 = "x.x.x" in msg_lower or "eli5" in msg_lower or "5 year old" in msg_lower
            index = max(count, 1 if eli5 else 0)
            ctx["consecutive_simplifications"] = min(index + 1, 4)
            alternatives = [tier.simplified_summary, tier.eli5_summary, tier.worked_example]
            if index < len(alternatives):
                text = alternatives[index]
            else:
                text = "We have tried the available simpler explanations. Which word or step is still confusing? " + (lesson.quizzes[0].prompt if lesson.quizzes else "Describe the part you are unsure about.")
            return {"action": "simplify_eli5" if eli5 else "simplify_ladder", "lesson_id": lesson.lesson_id,
                    "title": lesson.title, "level": "x.x.x" if eli5 or index > 0 else "x.x",
                    "text": text, "summary": text, "ladder_exhausted": index >= len(alternatives)}

        # 4. Check if message asks about a different known lesson (Topic Routing / Side Question)
        for cand_lesson in get_all_lessons():
            if cand_lesson.lesson_id != lesson.lesson_id:
                # Match title words
                words = [w.lower() for w in cand_lesson.title.split() if len(w) > 3]
                if any(w in msg_lower for w in words):
                    explicit = bool(re.search(r"\b(switch|change|new topic|teach me|start learning)\b", msg_lower))
                    if not ctx["in_side_question"]:
                        ctx["previous_topic"] = ctx["active_lesson_id"]
                    ctx["active_lesson_id"] = cand_lesson.lesson_id
                    ctx["in_side_question"] = not explicit
                    ctx["consecutive_simplifications"] = 0
                    if explicit:
                        ctx["previous_topic"] = None
                    side_tier = list(cand_lesson.tiers.values())[0]
                    return {
                        "action": "topic_changed" if explicit else "side_question_answered",
                        "lesson_id": cand_lesson.lesson_id,
                        "title": cand_lesson.title,
                        "text": (
                            f"**Side Question Note:** You asked about **{cand_lesson.title}**.\n\n"
                            f"{side_tier.content}\n\n"
                            f"> [!TIP] When you are ready to return to **{lesson.title}**, just say 'go back' or 'return'."
                        ),
                        "summary": side_tier.standard_summary,
                        "can_go_back": not explicit
                    }

        # 5. Default standard tutoring response
        return {
            "action": "teach_standard",
            "lesson_id": lesson.lesson_id,
            "title": lesson.title,
            "tier": ctx["active_tier"],
            "text": (
                f"### {lesson.title} ({ctx['active_tier'].title()} Level)\n\n"
                f"{tier.content}\n\n"
                f"**Worked Example:**\n{tier.worked_example}\n\n"
                f"**Common Pitfalls:**\n" + "\n".join([f"- {m}" for m in tier.common_mistakes])
            ),
            "summary": tier.standard_summary
        }

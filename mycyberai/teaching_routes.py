"""FastAPI endpoints for the unified TeachingSessionManager, interactive quizzes, and code breakdown."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import Any, Literal

from .teaching_session import (
    TeachingSessionManager,
    teach_code_line_by_line,
    format_code_teaching,
    simplify_progressive,
)


class SessionInitRequest(BaseModel):
    user_id: int = 1
    surface: Literal["web", "telegram", "kali_studio"] = "web"
    initial_tool: str = "strings"
    level: Literal["beginner", "intermediate", "advanced"] = "beginner"


class LevelUpdateRequest(BaseModel):
    session_id: str
    level: Literal["beginner", "intermediate", "advanced"]


class ToolUpdateRequest(BaseModel):
    session_id: str
    tool_id: str


class AskQuestionRequest(BaseModel):
    session_id: str
    question: str = Field(min_length=1, max_length=4000)


class QuizStartRequest(BaseModel):
    session_id: str
    tool_id: str | None = None
    level: Literal["beginner", "intermediate"] | None = None


class QuizAnswerRequest(BaseModel):
    session_id: str
    question_id: str
    choice: str = Field(min_length=1, max_length=1)


class CodeExplainRequest(BaseModel):
    code: str = Field(min_length=1, max_length=8000)
    language: str = "c"


class ProgressiveSimplifyRequest(BaseModel):
    topic: str = Field(min_length=1, max_length=200)


def router(manager: TeachingSessionManager) -> APIRouter:
    r = APIRouter(prefix="/api/teaching", tags=["teaching"])

    @r.post("/session")
    def get_or_create(req: SessionInitRequest):
        return manager.get_or_create_session(
            user_id=req.user_id,
            surface=req.surface,
            initial_tool=req.initial_tool,
            level=req.level,
        )

    @r.get("/session/{session_id}")
    def get_session(session_id: str):
        session = manager.get_session(session_id)
        if not session:
            raise HTTPException(404, f"Teaching session not found: {session_id}")
        return session

    @r.post("/level")
    def update_level(req: LevelUpdateRequest):
        try:
            manager.set_level(req.session_id, req.level)
            return {"status": "SUCCESS", "level": req.level}
        except ValueError as exc:
            raise HTTPException(400, str(exc))

    @r.post("/tool")
    def update_tool(req: ToolUpdateRequest):
        manager.set_tool(req.session_id, req.tool_id)
        return {"status": "SUCCESS", "tool_id": req.tool_id}

    @r.post("/ask")
    def ask(req: AskQuestionRequest):
        try:
            turn = manager.ask(req.session_id, req.question)
            return {
                "session_id": turn.session_id,
                "tool_id": turn.tool_id,
                "level": turn.level,
                "intent": turn.intent,
                "root_topic": turn.root_topic,
                "is_follow_up": turn.is_follow_up,
                "is_simplified": turn.is_simplified,
                "explanation": turn.explanation,
                "follow_up_questions": turn.follow_up_questions,
            }
        except KeyError as exc:
            raise HTTPException(404, str(exc))

    @r.post("/quiz/start")
    def start_quiz(req: QuizStartRequest):
        try:
            return manager.start_quiz(req.session_id, tool_id=req.tool_id, level=req.level)
        except KeyError as exc:
            raise HTTPException(404, str(exc))

    @r.post("/quiz/answer")
    def submit_answer(req: QuizAnswerRequest):
        try:
            return manager.submit_quiz_answer(req.session_id, req.question_id, req.choice)
        except KeyError as exc:
            raise HTTPException(404, str(exc))

    @r.get("/drills/{session_id}")
    def get_drills(session_id: str, limit: int = 5):
        return manager.get_review_drills(session_id, limit=limit)

    @r.post("/drills/{mistake_id}/reviewed")
    def mark_reviewed(mistake_id: int):
        manager.mark_drill_reviewed(mistake_id)
        return {"status": "SUCCESS", "mistake_id": mistake_id, "reviewed": True}

    @r.post("/code_explain")
    def explain_code(req: CodeExplainRequest):
        breakdown = teach_code_line_by_line(req.code, language=req.language)
        formatted = format_code_teaching(breakdown)
        return {"breakdown": breakdown, "formatted": formatted}

    @r.post("/simplify_progressive")
    def progressive_simplify(req: ProgressiveSimplifyRequest):
        return simplify_progressive(req.topic)

    @r.get("/summary/{session_id}")
    def study_summary(session_id: str):
        try:
            return manager.generate_study_summary(session_id)
        except KeyError as exc:
            raise HTTPException(404, str(exc))

    return r

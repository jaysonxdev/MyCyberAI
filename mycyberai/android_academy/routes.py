"""FastAPI Routes for Android Security Academy.

Exposes REST endpoints for curriculum, quizzes, APK static analysis,
simulated labs, and progress tracking.
"""

from fastapi import APIRouter, Request, HTTPException
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, ValidationError, Field
import base64

from .curriculum import get_all_lessons, get_lesson
from .models import Lesson, LabExercise, LabSubmission, LabResult, ApkAnalysisReport
from .labs import get_all_labs, get_lab, evaluate_submission
from .analyzer import ApkStaticAnalyzer, MAX_APK_SIZE
from .progress import ProgressStore
from .adaptive import AndroidAdaptiveTutor


router = APIRouter(prefix="/api/android", tags=["android_academy"])



class QuizSubmissionRequest(BaseModel):
    user_id: str = "default_learner"
    lesson_id: str
    question_id: str
    selected_index: int


class ChatMessageRequest(BaseModel):
    user_id: str = "default_learner"
    message: str = Field(min_length=1, max_length=2000)
    current_lesson_id: Optional[str] = None


class SyntheticAnalyzeRequest(BaseModel):
    filename: str = "synthetic.apk"
    apk_base64: str


@router.get("/lessons")
def list_lessons() -> List[Dict[str, Any]]:
    """List all available Android Security lessons."""
    lessons = get_all_lessons()
    return [
        {
            "lesson_id": l.lesson_id,
            "title": l.title,
            "category": l.category,
            "short_description": l.short_description,
            "tiers": list(l.tiers.keys()),
            "quiz_count": len(l.quizzes)
        }
        for l in lessons
    ]


@router.get("/lessons/{lesson_id}")
def get_lesson_detail(lesson_id: str) -> Dict[str, Any]:
    """Retrieve full lesson content including tiers and quizzes."""
    lesson = get_lesson(lesson_id)
    if not lesson:
        raise HTTPException(status_code=404, detail=f"Lesson '{lesson_id}' not found.")
    return lesson.model_dump()


@router.post("/lessons/{lesson_id}/complete")
def complete_lesson(request: Request, lesson_id: str, tier: str = "beginner", user_id: str = "default_learner"):
    """Mark a lesson tier as completed."""
    lesson = get_lesson(lesson_id)
    if not lesson:
        raise HTTPException(status_code=404, detail=f"Lesson '{lesson_id}' not found.")
    if tier not in lesson.tiers:
        raise HTTPException(status_code=422, detail="Unknown lesson tier")
    request.app.state.android_progress.record_lesson_completion(user_id=user_id, lesson_id=lesson_id, tier=tier)
    return {"status": "success", "user_id": user_id, "lesson_id": lesson_id, "tier": tier, "completion_scope": "explicit reading acknowledgement; quiz evidence is separate"}


@router.post("/quizzes/submit")
def submit_quiz_answer(request: Request, req: QuizSubmissionRequest):
    """Evaluate a quiz answer and record result."""
    lesson = get_lesson(req.lesson_id)
    if not lesson:
        raise HTTPException(status_code=404, detail="Lesson not found.")
    
    question = next((q for q in lesson.quizzes if q.question_id == req.question_id), None)
    if not question:
        raise HTTPException(status_code=404, detail="Question not found.")

    is_correct = (req.selected_index == question.correct_index)
    request.app.state.android_progress.record_quiz_attempt(
        user_id=req.user_id,
        lesson_id=req.lesson_id,
        question_id=req.question_id,
        selected_index=req.selected_index,
        is_correct=is_correct
    )

    return {
        "question_id": req.question_id,
        "is_correct": is_correct,
        "correct_index": question.correct_index,
        "explanation": question.explanation
    }


@router.get("/labs")
def list_labs() -> List[Dict[str, Any]]:
    """List all 7 simulated Android security labs."""
    labs = get_all_labs()
    return [
        {
            "lab_id": lab.lab_id,
            "title": lab.title,
            "difficulty": lab.difficulty,
            "scenario": lab.scenario,
            "safety_notice": lab.safety_notice
        }
        for lab in labs
    ]


@router.get("/labs/{lab_id}")
def get_lab_detail(lab_id: str) -> Dict[str, Any]:
    """Retrieve full details for a simulated lab exercise."""
    lab = get_lab(lab_id)
    if not lab:
        raise HTTPException(status_code=404, detail=f"Lab '{lab_id}' not found.")
    return lab.model_dump()


@router.post("/labs/submit")
def submit_lab(request: Request, submission: LabSubmission, user_id: str = "default_learner"):
    """Grade a simulated lab submission."""
    if get_lab(submission.lab_id) is None:
        raise HTTPException(status_code=404, detail="Unknown simulated lab")
    result = evaluate_submission(submission)
    request.app.state.android_progress.record_lab_completion(
        user_id=user_id,
        lab_id=submission.lab_id,
        passed=result.passed,
        score=result.score
    )
    return result.model_dump()


@router.post("/analyze/upload")
async def analyze_apk_upload(request: Request):
    """Upload and statically inspect an APK file (binary octet-stream)."""
    filename = request.headers.get("X-Filename", "uploaded.apk")
    content = await _bounded_body(request, MAX_APK_SIZE)
    if not content:
        raise HTTPException(status_code=400, detail="Empty file payload.")
    if len(content) > MAX_APK_SIZE:
        raise HTTPException(status_code=400, detail="Uploaded file exceeds 50 MB limit.")

    try:
        analyzer = ApkStaticAnalyzer(apk_source=content, filename=filename)
        report = analyzer.analyze()
        request.app.state.android_progress.record_apk_analysis(report.model_dump())
        return report.model_dump()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"APK Analysis Error: {str(e)}")


async def _bounded_body(request, limit):
    declared = request.headers.get("content-length")
    if declared:
        try:
            if int(declared) < 0 or int(declared) > limit:
                raise HTTPException(status_code=413, detail="Request body exceeds limit")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid Content-Length")
    body = bytearray()
    chunks = 0
    async for chunk in request.stream():
        chunks += 1
        if chunks > 100000 or len(body) + len(chunk) > limit:
            raise HTTPException(status_code=413, detail="Request body exceeds limit")
        body.extend(chunk)
    return bytes(body)


@router.post("/analyze/synthetic", openapi_extra={"requestBody": {"required": True, "content": {"application/json": {"schema": SyntheticAnalyzeRequest.model_json_schema()}}}})
async def analyze_synthetic_apk(request: Request):
    """Bound JSON before decoding base64; never execute synthetic APK content."""
    body = await _bounded_body(request, 4 * ((MAX_APK_SIZE + 2) // 3) + 16384)
    try:
        req = SyntheticAnalyzeRequest.model_validate_json(body)
    except ValidationError as e:
        raise HTTPException(status_code=422, detail="Invalid synthetic request") from e
    if len(req.apk_base64) > 4 * ((MAX_APK_SIZE + 2) // 3):
        raise HTTPException(status_code=413, detail="Encoded APK exceeds size limit")
    try:
        raw_bytes = base64.b64decode(req.apk_base64, validate=True)
    except (ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail="Invalid base64 encoding") from e

    try:
        analyzer = ApkStaticAnalyzer(apk_source=raw_bytes, filename=req.filename)
        report = analyzer.analyze()
        report.analysis_notes.insert(0, "SYNTHETIC INPUT: educational fixture; findings are not evidence about an installed app.")
        request.app.state.android_progress.record_apk_analysis(report.model_dump())
        return report.model_dump()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Synthetic APK Analysis Error: {str(e)}")


@router.get("/progress")
def get_progress(request: Request, user_id: str = "default_learner"):
    """Retrieve user progress statistics."""
    return request.app.state.android_progress.get_user_progress(user_id=user_id)


@router.post("/chat")
def chat_adaptive(request: Request, req: ChatMessageRequest):
    """Process an adaptive teaching message."""
    return request.app.state.android_tutor.process_message(
        user_id=req.user_id,
        message=req.message,
        current_lesson_id=req.current_lesson_id
    )


@router.get("/chat/context")
def chat_context(request: Request, user_id: str = "default_learner"):
    return request.app.state.android_progress.tutor_context(user_id)


class LessonSelectionRequest(BaseModel):
    user_id: str = Field(default="default_learner", max_length=128)
    lesson_id: str
    tier: str = "beginner"


@router.post("/chat/select")
def select_lesson(request: Request, req: LessonSelectionRequest):
    lesson = get_lesson(req.lesson_id)
    if lesson is None or req.tier not in lesson.tiers:
        raise HTTPException(status_code=422, detail="Unknown lesson or tier")
    with request.app.state.android_progress.tutor_turn(req.user_id) as state:
        if state.get("active_lesson_id") != req.lesson_id or state.get("active_tier") != req.tier:
            state.update(active_lesson_id=req.lesson_id, active_tier=req.tier, previous_topic=None,
                         in_side_question=False, consecutive_simplifications=0)
        state["client_lesson_id"] = req.lesson_id
    return {"lesson_id": req.lesson_id, "tier": req.tier, "completed": False}

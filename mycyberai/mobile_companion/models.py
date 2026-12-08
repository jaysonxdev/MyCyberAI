"""Data Models for Mobile Companion Subsystem.

Provides Pydantic models for offline lessons, multi-tier simplifications,
quizzes, deterministic simulations, local progress profiles, and future sync packets.
"""

from enum import Enum
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field, ConfigDict
import datetime
import uuid


class SimplificationTier(str, Enum):
    STANDARD = "standard"
    XX = "xx"       # Practical simplification
    XXX = "xxx"     # ELI5 analogy


class QuizOption(BaseModel):
    text: str
    is_correct: bool = False
    explanation: str = ""


class QuizQuestion(BaseModel):
    question_id: str
    question_text: str
    options: List[QuizOption]


class Quiz(BaseModel):
    quiz_id: str
    title: str
    questions: List[QuizQuestion]


class MobileLesson(BaseModel):
    lesson_id: str
    track_id: str  # 'kali' or 'android'
    title: str
    category: str
    standard_content: str
    xx_content: str
    xxx_content: str
    quiz: Optional[Quiz] = None
    estimated_minutes: int = 10


class ExerciseOption(BaseModel):
    text: str
    is_correct: bool = False
    feedback: str = ""


class ExerciseStep(BaseModel):
    step_index: int
    title: str
    instruction: str
    simulated_terminal_output: str
    prompt_question: str
    options: List[ExerciseOption]


class SimulatedExercise(BaseModel):
    exercise_id: str
    kind: str  # 'investigation', 'supervised_lab', 'android_security'
    title: str
    description: str
    scenario_context: str
    steps: List[ExerciseStep]
    is_simulation_only: bool = True


class LessonStatus(str, Enum):
    NOT_STARTED = "not_started"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"


class LessonProgress(BaseModel):
    lesson_id: str
    status: LessonStatus = LessonStatus.NOT_STARTED
    last_accessed: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    quiz_score_percent: Optional[int] = None
    is_bookmarked: bool = False


class UserPreferences(BaseModel):
    dark_mode: bool = True
    font_scale: float = 1.0
    low_memory_mode: bool = False
    haptic_feedback: bool = True
    offline_cache_only: bool = True


class UserProfile(BaseModel):
    profile_id: str = "local_companion_user"
    last_active_lesson_id: Optional[str] = None
    progress_map: Dict[str, LessonProgress] = Field(default_factory=dict)
    completed_exercise_ids: List[str] = Field(default_factory=list)
    preferences: UserPreferences = Field(default_factory=UserPreferences)
    created_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())


class SyncState(str, Enum):
    DISABLED = "disabled"
    UNPAIRED = "unpaired"
    PAIRING_PENDING = "pairing_pending"
    PAIRED_READY = "paired_ready"
    ERROR = "error"


class PairingCredentials(BaseModel):
    device_id: str
    pairing_code: str = Field(repr=False, exclude=True)
    shared_secret_token: str = Field(repr=False, exclude=True)
    paired_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())


class SyncPacket(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    packet_id: str = Field(default_factory=lambda: f"pkt-{uuid.uuid4().hex[:8]}")
    source_device_id: str
    target_device_id: str
    session_id: str = ""
    message_type: str = "profile_change"
    sequence: int = 0
    device_id: str = ""
    protocol_version: str = "3.0.0"
    payload_hash: str
    signature: str
    timestamp: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
    payload_data: Dict[str, Any] = Field(default_factory=dict)

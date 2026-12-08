"""MyCyberAI Offline Android Mobile Companion Subsystem.

Phase 14: Standalone offline mobile prototype focusing on cybersecurity education,
multi-tier simplification (standard, xx, xxx), deterministic simulated exercises,
local profile storage and backup, and disabled-by-default desktop sync interfaces.
"""

from .models import (
    SimplificationTier, QuizOption, QuizQuestion, Quiz,
    MobileLesson, ExerciseOption, ExerciseStep, SimulatedExercise,
    LessonStatus, LessonProgress, UserPreferences, UserProfile,
    SyncState, PairingCredentials, SyncPacket
)
from .curriculum import BUNDLED_LESSONS, MobileCurriculumRepository
from .simulation import BUNDLED_EXERCISES, MobileSimulationRunner
from .storage import MobileStorageManager
from .sync import DesktopSyncManager
from .routes import router as mobile_router
from .adapter import (
    attach_mobile_companion_to_app, attach_mobile_to_academy,
    attach_mobile_to_investigation, attach_mobile_to_supervised,
    attach_mobile_to_android, attach_mobile_to_research,
    attach_mobile_to_training
)

__version__ = "1.0.0"

__all__ = [
    "SimplificationTier", "QuizOption", "QuizQuestion", "Quiz",
    "MobileLesson", "ExerciseOption", "ExerciseStep", "SimulatedExercise",
    "LessonStatus", "LessonProgress", "UserPreferences", "UserProfile",
    "SyncState", "PairingCredentials", "SyncPacket",
    "BUNDLED_LESSONS", "MobileCurriculumRepository",
    "BUNDLED_EXERCISES", "MobileSimulationRunner",
    "MobileStorageManager", "DesktopSyncManager", "mobile_router",
    "attach_mobile_companion_to_app", "attach_mobile_to_academy",
    "attach_mobile_to_investigation", "attach_mobile_to_supervised",
    "attach_mobile_to_android", "attach_mobile_to_research",
    "attach_mobile_to_training"
]

"""MyCyberAI Kali Learning Academy module (Phase 8).

An offline-first, structured Kali Linux and cybersecurity learning system.
"""

from .curriculum import (
    CURRICULUM_PATHS,
    get_learning_path,
    get_lesson,
    list_all_lessons,
    list_learning_paths,
)
from .adaptive import AcademyAdaptiveTutor, QuizSubmission, QuizGradingResult
from .labs import LAB_FIXTURES, get_lab_fixture, list_lab_fixtures, evaluate_lab_exercise
from .progress import AcademyProgressStore
from .service import AcademyService
from .routes import create_academy_router
from .adapter import attach_academy_to_app

__all__ = [
    'CURRICULUM_PATHS',
    'get_learning_path',
    'get_lesson',
    'list_all_lessons',
    'list_learning_paths',
    'AcademyAdaptiveTutor',
    'QuizSubmission',
    'QuizGradingResult',
    'LAB_FIXTURES',
    'get_lab_fixture',
    'list_lab_fixtures',
    'evaluate_lab_exercise',
    'AcademyProgressStore',
    'AcademyService',
    'create_academy_router',
    'attach_academy_to_app',
]

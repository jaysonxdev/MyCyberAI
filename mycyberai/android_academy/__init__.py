"""MyCyberAI Android Security & Reverse Engineering Academy.

Phase 11: Offline-first Android security education, static APK analysis,
safe simulation labs, and adaptive pedagogical guidance.
Zero host execution, zero live ADB, zero device connections.
"""

from .models import (
    Severity, Confidence, MasvsCategory, ComponentType,
    Finding, PermissionInfo, AndroidComponent, SigningCertificate,
    ApkAnalysisReport, QuizQuestion, LessonTier, Lesson,
    LabExercise, LabSubmission, LabResult
)
from .parser import parse_manifest_bytes, ParsedManifest, BinaryAxmlParser
from .findings import create_finding, FINDING_CATALOG
from .analyzer import ApkStaticAnalyzer, MAX_APK_SIZE, MAX_ZIP_ENTRIES
from .curriculum import get_all_lessons, get_lesson
from .labs import get_all_labs, get_lab, evaluate_submission
from .progress import ProgressStore
from .adaptive import AndroidAdaptiveTutor
from .routes import router as android_router
from .adapter import (
    attach_android_to_app,
    attach_android_to_academy,
    attach_android_to_investigation,
    attach_android_to_supervised
)

__version__ = "1.0.0"

__all__ = [
    "Severity", "Confidence", "MasvsCategory", "ComponentType",
    "Finding", "PermissionInfo", "AndroidComponent", "SigningCertificate",
    "ApkAnalysisReport", "QuizQuestion", "LessonTier", "Lesson",
    "LabExercise", "LabSubmission", "LabResult",
    "parse_manifest_bytes", "ParsedManifest", "BinaryAxmlParser",
    "create_finding", "FINDING_CATALOG",
    "ApkStaticAnalyzer", "MAX_APK_SIZE", "MAX_ZIP_ENTRIES",
    "get_all_lessons", "get_lesson",
    "get_all_labs", "get_lab", "evaluate_submission",
    "ProgressStore", "AndroidAdaptiveTutor",
    "android_router", "attach_android_to_app",
    "attach_android_to_academy", "attach_android_to_investigation", "attach_android_to_supervised"
]

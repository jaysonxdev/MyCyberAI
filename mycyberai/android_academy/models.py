"""Data models for the Android Security & Reverse Engineering Academy."""

from enum import Enum
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field
import datetime


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Confidence(str, Enum):
    CONFIRMED = "CONFIRMED"
    HEURISTIC = "HEURISTIC"


class MasvsCategory(str, Enum):
    MASVS_STORAGE = "MASVS-STORAGE"
    MASVS_CRYPTO = "MASVS-CRYPTO"
    MASVS_AUTH = "MASVS-AUTH"
    MASVS_NETWORK = "MASVS-NETWORK"
    MASVS_PLATFORM = "MASVS-PLATFORM"
    MASVS_CODE = "MASVS-CODE"
    MASVS_RESILIENCE = "MASVS-RESILIENCE"


class ComponentType(str, Enum):
    ACTIVITY = "activity"
    SERVICE = "service"
    RECEIVER = "receiver"
    PROVIDER = "provider"


class PermissionInfo(BaseModel):
    name: str
    protection_level: str = "normal"
    is_dangerous: bool = False
    description: str = ""
    is_custom: bool = False


class AndroidComponent(BaseModel):
    name: str
    component_type: ComponentType
    exported: bool = False
    permission: Optional[str] = None
    intent_filters: List[Dict[str, Any]] = Field(default_factory=list)


class SigningCertificate(BaseModel):
    has_v1_signature: bool = Field(default=False, description="Legacy field remains false: signature verification is not implemented. details.signature_artifacts lists unverified metadata only.")
    signer_name: Optional[str] = None
    issuer: Optional[str] = None
    sha256_fingerprint: Optional[str] = None
    is_debug_cert: bool = Field(default=False, description="Certificate identity is not classified; false is not a trust clearance.")
    details: Dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    finding_id: str
    title: str
    severity: Severity
    confidence: Confidence
    masvs_category: MasvsCategory
    evidence_source: str
    explanation: str
    impact: str
    remediation: str


class ApkAnalysisReport(BaseModel):
    analysis_notes: List[str] = Field(default_factory=list)
    filename: str
    file_size_bytes: int
    sha256_hash: str
    package_name: str
    version_code: Optional[int] = None
    version_name: Optional[str] = None
    min_sdk_version: Optional[int] = None
    target_sdk_version: Optional[int] = None
    compile_sdk_version: Optional[int] = None
    is_debuggable: bool = False
    allows_backup: bool = True
    uses_cleartext_traffic: bool = False
    permissions: List[PermissionInfo] = Field(default_factory=list)
    components: List[AndroidComponent] = Field(default_factory=list)
    signing_info: SigningCertificate = Field(default_factory=SigningCertificate)
    findings: List[Finding] = Field(default_factory=list)
    summary_counts: Dict[str, int] = Field(default_factory=dict)
    analyzed_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    safety_notice: str = "[OFFLINE STATIC ANALYSIS ONLY - NO HOST OR DEVICE EXECUTION]"


class QuizQuestion(BaseModel):
    question_id: str
    prompt: str
    options: List[str]
    correct_index: int
    explanation: str


class LessonTier(BaseModel):
    tier_id: str  # beginner, intermediate, advanced
    title: str
    content: str
    standard_summary: str
    simplified_summary: str  # x.x
    eli5_summary: str  # x.x.x
    worked_example: str
    common_mistakes: List[str] = Field(default_factory=list)


class Lesson(BaseModel):
    lesson_id: str
    title: str
    category: str
    short_description: str
    tiers: Dict[str, LessonTier]
    quizzes: List[QuizQuestion] = Field(default_factory=list)


class LabExercise(BaseModel):
    lab_id: str
    title: str
    difficulty: str
    scenario: str
    inert_fixture_manifest: str
    inert_fixture_code: str
    objectives: List[str]
    hints: List[str]
    solution_criteria: Dict[str, Any]
    safety_notice: str = "[SIMULATION ONLY - INERT FIXTURE - NO HOST EXECUTION]"


class LabSubmission(BaseModel):
    lab_id: str
    answers: Dict[str, str] = Field(default_factory=dict)
    findings_reported: List[str] = Field(default_factory=list)


class LabResult(BaseModel):
    lab_id: str
    passed: bool
    score: int
    max_score: int
    feedback: str
    detected_flaws: List[str] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)


class AdaptiveQuery(BaseModel):
    user_id: str = "default_learner"
    lesson_id: str
    message: str
    requested_topic: Optional[str] = None
    level: str = "standard"  # standard, xx, xxx

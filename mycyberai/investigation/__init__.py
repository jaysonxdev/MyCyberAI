"""Cybersecurity Investigation Lab package for MyCyberAI (Phase 9).

Extends the Phase 8 Kali Learning Academy with realistic, inert, offline
incident investigation scenarios, evidence analysis, guided decision points,
adaptive tutoring, and structured incident reporting.
"""

from .models import (
    EvidenceArtifact,
    HypothesisOption,
    GuidedStep,
    ScenarioAnswerKey,
    InvestigationScenario,
    InvestigationFinding,
    StepEvaluation,
    InvestigationReport,
    InvestigationSessionState,
)
from .scenarios import (
    get_all_scenarios,
    get_scenario,
    validate_scenario_integrity,
    SAFETY_WATERMARK,
)
from .evaluator import InvestigationEvaluator
from .adaptive import InvestigationAdaptiveTutor
from .progress import InvestigationProgressStore
from .engine import InvestigationEngine
from .adapter import attach_investigation_to_app, create_standalone_investigation_app

__all__ = [
    "EvidenceArtifact",
    "HypothesisOption",
    "GuidedStep",
    "ScenarioAnswerKey",
    "InvestigationScenario",
    "InvestigationFinding",
    "StepEvaluation",
    "InvestigationReport",
    "InvestigationSessionState",
    "get_all_scenarios",
    "get_scenario",
    "validate_scenario_integrity",
    "SAFETY_WATERMARK",
    "InvestigationEvaluator",
    "InvestigationAdaptiveTutor",
    "InvestigationProgressStore",
    "InvestigationEngine",
    "attach_investigation_to_app",
    "create_standalone_investigation_app",
]

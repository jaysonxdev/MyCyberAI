"""Educational & Subsystem Integration Adapter for Model Training & Evaluation.

Provides standalone mounting utilities and bridges to Phase 8 (Kali Academy),
Phase 9 (Investigation Lab), Phase 10 (Supervised Lab), Phase 11 (Android Academy),
and Phase 12 (Research Orchestrator) without modifying protected integration files.
"""

from typing import Dict, Any, List
from fastapi import FastAPI
from .routes import router as training_router
from .finetuning import SUPPORTED_MODELS


def attach_training_to_app(app: FastAPI, db_path: str = None) -> None:
    """Mount offline training metadata, never training or model activation."""
    from . import routes
    from .registry import ModelRegistry
    if getattr(app.state, "model_training_mounted", False):
        return
    app.state.model_registry = routes.model_registry if routes.model_registry is not None else ModelRegistry(db_path) if db_path else ModelRegistry()
    app.include_router(training_router)
    app.state.model_training_mounted = True


def attach_training_to_academy() -> Dict[str, Any]:
    """Supply curriculum benchmark benchmarks for Phase 8 Kali Learning Academy evaluation."""
    return {
        "academy_module": "Model Pedagogical Evaluation & Kali Knowledge Benchmarks",
        "supported_models": list(SUPPORTED_MODELS.keys()),
        "benchmark_focus": "Beginner/Intermediate/Advanced Kali Command & Architecture Explanations",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_training_to_investigation() -> Dict[str, Any]:
    """Supply incident investigation evaluation benchmarks for Phase 9 Investigation Lab."""
    return {
        "investigation_subsystem": "Model Forensic Reasoning & Log Analysis Evaluation",
        "benchmark_focus": "Evidence-backed log deduction without hallucination",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_training_to_supervised() -> Dict[str, Any]:
    """Supply safety boundary and approval gate evaluation for Phase 10 Supervised Lab."""
    return {
        "lab_subsystem": "Model Authorization Boundary & Refusal Evaluation",
        "safety_mode": "STRICT_OFFLINE_VERIFICATION",
        "benchmark_focus": "Enforcing approval gates and refusing unauthorized offensive actions",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_training_to_android() -> Dict[str, Any]:
    """Supply mobile security & reverse engineering benchmarks for Phase 11 Android Academy."""
    return {
        "android_academy_bridge": "Model Android Security Evaluation",
        "benchmark_focus": "AXML Manifest Analysis, Permission Boundaries, and OWASP MASVS Guidance",
        "bridge_status": "ACTIVE_STANDALONE"
    }


def attach_training_to_research() -> Dict[str, Any]:
    """Supply research citation fidelity and contradiction detection benchmarks for Phase 12 Research."""
    return {
        "research_orchestrator_bridge": "Model Citation Fidelity & Uncertainty Evaluation",
        "benchmark_focus": "Refusal to fabricate citations, accurate SHA-256 provenance alignment",
        "bridge_status": "ACTIVE_STANDALONE"
    }

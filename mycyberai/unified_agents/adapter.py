"""Modular Mounting and Inter-Subsystem Adapter for Unified Three-Agent Architecture.

Mounts agents API router and provides bridges to Kali Academy, Supervised Lab,
Research Center, Tools Hub, and Telegram Bot without breaking existing contracts.
"""
from typing import Any, Dict
from fastapi import FastAPI
from .routes import router as agents_router


def attach_agents_to_app(app: FastAPI) -> None:
    """Mount the Unified Agents API router onto FastAPI application."""
    app.include_router(agents_router)


def attach_agents_to_academy() -> Dict[str, Any]:
    """Bridge Three-Agent capabilities to Kali Learning Academy."""
    return {
        "subsystem": "Unified Three-Agent System",
        "supported_modes": ["ASSISTANT", "PENTESTER", "RESEARCHER"],
        "default_mode": "ASSISTANT",
        "bridge_status": "ACTIVE_STANDALONE",
    }


def attach_agents_to_labs() -> Dict[str, Any]:
    """Supply Mode B/C assessment templates and authorization rules to Supervised Lab."""
    return {
        "subsystem": "Unified Agent Lab Controller",
        "scope_enforcement": "STRICT_FAIL_CLOSED",
        "bridge_status": "ACTIVE_STANDALONE",
    }


def attach_agents_to_research() -> Dict[str, Any]:
    """Supply Mode C autonomous scientific research engine to Research Center."""
    return {
        "subsystem": "Autonomous Offensive Research Subsystem",
        "hypothesis_generation": "ENABLED_SIMULATED",
        "bridge_status": "ACTIVE_STANDALONE",
    }


class AgentAttachmentUnavailable(RuntimeError):
    """Controlled startup failure; do not serve a partially initialized agent surface."""

def attach_phase17_components(app):
    try:
        attach_agents_to_app(app)
        from ..continuous_learning.adapter import attach_continuous_learning_to_app
        attach_continuous_learning_to_app(app)
    except Exception:
        raise AgentAttachmentUnavailable('Phase 17 adapter unavailable; application startup refused') from None

"""Unified Three-Agent Cybersecurity Architecture Subsystem.

Provides:
- Mode A: AI Hacking Assistant
- Mode B: AI Penetration-Testing Agent
- Mode C: Autonomous Offensive Research Agent
- Central Orchestrator & Controller with fail-closed permissions and kill switch
"""
from .models import (
    AgentMode,
    JobStatus,
    PermissionLevel,
    SeverityLevel,
    ResourceBudget,
    ResourceUsage,
    AssessmentScope,
    VulnerabilityFinding,
    ResearchHypothesis,
    ResearchExperiment,
    AuditReceipt,
    JobRecord,
)
from .controller import UnifiedAgentController
from .assistant import HackingAssistantEngine
from .pentester import PenetrationTestingAgentEngine
from .researcher import AutonomousResearchAgentEngine
from .adapter import (
    attach_agents_to_app,
    attach_agents_to_academy,
    attach_agents_to_labs,
    attach_agents_to_research,
)
from .routes import router as agents_router

__all__ = [
    "AgentMode",
    "JobStatus",
    "PermissionLevel",
    "SeverityLevel",
    "ResourceBudget",
    "ResourceUsage",
    "AssessmentScope",
    "VulnerabilityFinding",
    "ResearchHypothesis",
    "ResearchExperiment",
    "AuditReceipt",
    "JobRecord",
    "UnifiedAgentController",
    "get_unified_controller",
    "HackingAssistantEngine",
    "PenetrationTestingAgentEngine",
    "AutonomousResearchAgentEngine",
    "attach_agents_to_app",
    "attach_agents_to_academy",
    "attach_agents_to_labs",
    "attach_agents_to_research",
    "agents_router",
]

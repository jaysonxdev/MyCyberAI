"""Standalone adapters for the Supervised Cybersecurity Lab (Phase 10).

Provides:
- Non-intrusive FastAPI mounting without modifying shared files like api.py.
- Standalone educational integration bridges connecting to:
  - Kali Learning Academy (Phase 8)
  - Cybersecurity Investigation Lab (Phase 9)
  - Teaching Studio
"""

from __future__ import annotations

import os
from typing import Any, Dict, Optional
from fastapi import FastAPI

from .progress import SupervisedLabStore
from .audit import AuditJournal
from .approval import ApprovalManager
from .simulator import SimulationEngine
from .session import LabSessionManager
from .routes import create_supervised_router


def _route_keys(routes):
    for route in routes:
        for method in getattr(route, 'methods', ()):
            yield (getattr(route, 'path', None), method)
        nested = getattr(route, 'original_router', None)
        if nested is not None:
            yield from _route_keys(nested.routes)


def attach_supervised_to_app(
    app: FastAPI,
    db_path: Optional[str] = None,
    manager: Optional[LabSessionManager] = None,
) -> LabSessionManager:
    """Mount the Supervised Cybersecurity Lab router and state onto an existing FastAPI app.

    Enables Phase 10 functionality with zero modifications to api.py.
    """
    attached = getattr(app.state, '_supervised_lab_attached', False)
    if attached and manager is None and db_path is None:
        return app.state.supervised
    if not attached:
        prospective = create_supervised_router(manager)
        if set(_route_keys(app.routes)) & set(_route_keys(prospective.routes)):
            raise ValueError('Conflicting Supervised Lab routes already registered')
    if manager is None:
        if db_path is None:
            db_path = os.getenv("MYCYBERAI_SUPERVISED_DB", "data/supervised_lab.db")
        store = SupervisedLabStore(db_path)
        audit = AuditJournal(db_path)
        approval_mgr = ApprovalManager(audit)
        simulator = SimulationEngine(approval_mgr, audit)
        manager = LabSessionManager(store, audit, approval_mgr, simulator)

    app.state.supervised = manager
    if not attached:
        app.include_router(create_supervised_router(manager))
        app.state._supervised_lab_attached = True
    return manager


def create_standalone_supervised_app(db_path: str = "data/supervised_lab.db") -> FastAPI:
    """Create a standalone FastAPI application hosting only the Supervised Cybersecurity Lab."""
    app = FastAPI(title="MyCyberAI Supervised Lab", version="1.0.0")
    store = SupervisedLabStore(db_path)
    audit = AuditJournal(db_path)
    approval_mgr = ApprovalManager(audit)
    simulator = SimulationEngine(approval_mgr, audit)
    manager = LabSessionManager(store, audit, approval_mgr, simulator)

    attach_supervised_to_app(app, db_path=db_path, manager=manager)
    return app


# ==============================================================================
# Standalone Educational Integration Bridges
# ==============================================================================

class AcademySupervisedBridge:
    """Connects Academy lesson workflows to supervised practical simulation exercises."""

    def __init__(self, manager: LabSessionManager):
        self.manager = manager

    def create_practical_session_for_lesson(self, lesson_id: str, user_id: str = "student-1") -> Dict[str, Any]:
        """Map an Academy lesson ID to its corresponding supervised exercise."""
        mapping = {
            "linux_shell_and_navigation": "ex_linux_fs",
            "linux_permissions_and_ownership": "ex_file_perms",
            "networking_tcp_ip_dns_http": "ex_net_interfaces",
            "traffic_analysis_wireshark": "ex_packet_analysis",
            "forensics_artifacts_and_triage": "ex_security_logs",
            "methodology_roe_and_reporting": "ex_ir_containment",
        }
        ex_id = mapping.get(lesson_id, "ex_linux_fs")
        session = self.manager.create_session(exercise_id=ex_id, user_id=user_id)
        return {
            "academy_lesson_id": lesson_id,
            "supervised_session_id": session.session_id,
            "exercise_id": ex_id,
            "scope": session.scope.model_dump(),
        }


class InvestigationSupervisedBridge:
    """Allows incident response triage exercises to trigger supervised simulated containment."""

    def __init__(self, manager: LabSessionManager):
        self.manager = manager

    def create_containment_session_for_scenario(self, scenario_id: str, user_id: str = "investigator-1") -> Dict[str, Any]:
        """Map an Investigation scenario to an authorized supervised containment exercise."""
        mapping = {
            "scenario_ssh_brute_force": "ex_security_logs",
            "scenario_web_access_log": "ex_service_configs",
            "scenario_incident_containment": "ex_ir_containment",
            "scenario_dns_tunneling": "ex_packet_analysis",
            "scenario_endpoint_persistence": "ex_file_perms",
        }
        ex_id = mapping.get(scenario_id, "ex_ir_containment")
        session = self.manager.create_session(exercise_id=ex_id, user_id=user_id)
        return {
            "scenario_id": scenario_id,
            "supervised_session_id": session.session_id,
            "exercise_id": ex_id,
            "scope": session.scope.model_dump(),
        }

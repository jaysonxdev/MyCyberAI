"""Standalone adapter for the Cybersecurity Investigation Lab (Phase 9).

Provides non-intrusive integration with the MyCyberAI FastAPI application
without modifying shared, integration-sensitive files such as api.py.
"""

from __future__ import annotations

import os
from typing import Optional
from fastapi import FastAPI

from .progress import InvestigationProgressStore
from .engine import InvestigationEngine
from .routes import create_investigation_router


def _route_paths(routes):
    for route in routes:
        path = getattr(route, 'path', None)
        if path is not None:
            yield path
        included = getattr(route, 'original_router', None)
        if included is not None:
            yield from _route_paths(included.routes)


def attach_investigation_to_app(
    app: FastAPI,
    db_path: Optional[str] = None,
    engine: Optional[InvestigationEngine] = None,
) -> InvestigationEngine:
    """Mount the Cybersecurity Investigation Lab router and state onto an existing FastAPI app.

    Enables Phase 9 functionality with zero modifications to api.py.
    """
    attached = getattr(app.state, '_investigation_attached', False)
    if not attached and any(path == '/api/investigation' or path.startswith('/api/investigation/') for path in _route_paths(app.routes)):
        raise ValueError('Conflicting Investigation routes are already registered')
    if attached and engine is None and db_path is None:
        return app.state.investigation
    if engine is None:
        if db_path is None:
            db_path = os.getenv("MYCYBERAI_INVESTIGATION_DB", "data/investigation_lab.db")
        store = InvestigationProgressStore(db_path)
        engine = InvestigationEngine(store)

    app.state.investigation = engine
    if not attached:
        router = create_investigation_router(engine)
        app.include_router(router)
        app.state._investigation_attached = True
    return engine


def create_standalone_investigation_app(db_path: str = "data/investigation_lab.db") -> FastAPI:
    """Create a standalone FastAPI application hosting only the Cybersecurity Investigation Lab."""
    app = FastAPI(title="MyCyberAI Investigation Lab", version="1.0.0")
    store = InvestigationProgressStore(db_path)
    engine = InvestigationEngine(store)
    attach_investigation_to_app(app, db_path=db_path, engine=engine)
    return app

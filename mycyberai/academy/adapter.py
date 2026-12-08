"""Standalone adapter for the Kali Learning Academy (Phase 8).

Provides seamless, non-intrusive integration with the MyCyberAI FastAPI application
without modifying shared, integration-sensitive files such as api.py.
"""

from __future__ import annotations

import os
from typing import Optional
from fastapi import FastAPI

from .progress import AcademyProgressStore
from .service import AcademyService
from .routes import create_academy_router


def _route_paths(routes):
    for route in routes:
        path = getattr(route, 'path', None)
        if path is not None:
            yield path
        included = getattr(route, 'original_router', None)
        if included is not None:
            yield from _route_paths(included.routes)


def attach_academy_to_app(
    app: FastAPI,
    db_path: Optional[str] = None,
    service: Optional[AcademyService] = None,
) -> AcademyService:
    """Mount the Kali Learning Academy router and state onto an existing FastAPI app.

    Enables Phase 8 functionality with zero modifications to api.py.
    """
    attached = getattr(app.state, '_academy_attached', False)
    if not attached and any(path == '/api/academy' or path.startswith('/api/academy/') for path in _route_paths(app.routes)):
        raise ValueError('Conflicting Academy routes are already registered')
    existing = getattr(app.state, 'academy', None)
    if attached and service is None and db_path is None:
        return existing
    if service is None:
        if db_path is None:
            # Fallback to store on app.state if present, or environment, or default path
            if hasattr(app.state, "store") and hasattr(app.state.store, "path"):
                db_path = app.state.store.path
            else:
                db_path = os.getenv("MYCYBERAI_DATABASE", "data/chats.sqlite3")
        store = AcademyProgressStore(db_path)
        service = AcademyService(store)

    app.state.academy = service
    if not attached:
        router = create_academy_router(service)
        app.include_router(router)
        app.state._academy_attached = True
    return service


def create_standalone_academy_app(db_path: str = "data/chats.sqlite3") -> FastAPI:
    """Create a standalone FastAPI application hosting only the Kali Learning Academy."""
    app = FastAPI(title="MyCyberAI Kali Learning Academy", version="1.0.0")
    store = AcademyProgressStore(db_path)
    service = AcademyService(store)
    attach_academy_to_app(app, db_path=db_path, service=service)
    return app

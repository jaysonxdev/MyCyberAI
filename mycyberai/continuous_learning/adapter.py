"""Adapter and Mount Utilities for Continuous Learning Subsystem."""
from typing import Any, Dict
from fastapi import FastAPI
from .routes import router as learning_engine_router


def attach_continuous_learning_to_app(app: FastAPI) -> None:
    """Mount the Continuous Learning router onto the FastAPI application."""
    app.include_router(learning_engine_router)


def attach_learning_to_agents() -> Dict[str, Any]:
    return {
        "subsystem": "Continuous Learning Engine",
        "held_out_benchmarks": True,
        "auto_promotion": False,
        "bridge_status": "ACTIVE_STANDALONE",
    }

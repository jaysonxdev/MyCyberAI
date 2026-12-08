"""FastAPI Router for Continuous Learning Subsystem.

Exposes endpoints for Triggering Learning Cycles, Inspecting Benchmarks,
and Managing Checkpoints & Rollbacks.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException
from .models import CycleReport, LearningCheckpoint
from .engine import ContinuousLearningEngine

router = APIRouter(prefix="/api/learning-engine", tags=["Continuous Learning"])
_engine: Optional[ContinuousLearningEngine] = None


def get_engine() -> ContinuousLearningEngine:
    global _engine
    if _engine is None:
        _engine = ContinuousLearningEngine()
    return _engine


@router.get("/status")
async def get_status() -> Dict[str, Any]:
    """Retrieve current continuous learning status and metrics."""
    eng = get_engine()
    contam = eng.dataset_mgr.check_contamination()
    return {
        **eng.get_status(),
        "total_cycles_completed": None,
        "active_prompt_version": None,
        "dataset": {
            "total_challenges": len(eng.dataset_mgr.challenges),
            "train_samples": contam.total_train_samples,
            "held_out_samples": contam.total_eval_samples,
            "contamination_detected": contam.is_contaminated,
        },
        "contamination_detected": contam.is_contaminated,
        "auto_model_promotion": "DISABLED_BY_POLICY",
        "live_gpu_training": "DISABLED_OFFLINE_ONLY",
    }


@router.post("/cycle", response_model=CycleReport)
@router.post("/cycle/run", response_model=CycleReport)
async def run_cycle() -> CycleReport:
    """Run deterministic fixture rubrics only, never model training or evaluation."""
    eng = get_engine()
    try:
        return eng.run_learning_cycle()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@router.get("/metrics")
async def get_metrics() -> List[CycleReport]:
    """Retrieve full history of completed continuous learning cycles."""
    eng = get_engine()
    return eng.cycle_history


@router.get("/checkpoints")
async def list_checkpoints() -> List[LearningCheckpoint]:
    """List available continuous learning checkpoints."""
    eng = get_engine()
    return eng.checkpoints


@router.post("/rollback/{checkpoint_id}")
async def rollback(checkpoint_id: str) -> Dict[str, Any]:
    """Check a fixture checkpoint reference without changing any model state."""
    eng = get_engine()
    success = eng.rollback_to_checkpoint(checkpoint_id)
    if not success:
        raise HTTPException(status_code=404, detail="Checkpoint not found.")
    return {"status": "FIXTURE_METADATA_ONLY", "checkpoint_id": checkpoint_id, "model_changed": False, "evaluation_status": "NOT_EVALUATED"}

"""FastAPI Routes for Local Model Training & Evaluation Subsystem.

Exposes REST endpoints for evaluation benchmarks, dataset validation/screening,
LoRA/QLoRA configuration verification, comparison reporting, and model registry governance.
"""

from fastapi import APIRouter, HTTPException, Query, Body, Request, Response, Depends
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field

from .models import (
    BenchmarkCategory, EvalSample, EvaluationReport, DatasetSample,
    DatasetProvenance, TrainingConfig, HardwareRequirements, ComparisonReport,
    ApprovalStatus, ModelRegistryRecord
)
from .evaluation import BENCHMARK_SAMPLES, run_evaluation, mock_model_responder
from .datasets import DatasetPipeline, create_synthetic_cybersecurity_corpus
from .finetuning import get_hardware_matrix, validate_training_config
from .comparison import ModelComparisonEngine
from .registry import ModelRegistry


def no_cached_governance(response: Response):
    response.headers["Cache-Control"] = "no-store"

router = APIRouter(prefix="/api/training", tags=["model_training"], dependencies=[Depends(no_cached_governance)])
# Compatibility for explicitly injected standalone tests; no import-time database or trusted verifier.
model_registry = None

def registry_for(request: Request):
    registry = getattr(request.app.state, "model_registry", None) or model_registry
    if registry is None:
        raise HTTPException(503, "Model registry adapter is not configured")
    return registry

comparison_engine = ModelComparisonEngine()


class RunBenchmarkRequest(BaseModel):
    model_id: str = "Qwen/Qwen2.5-7B-Instruct-Cyber-LoRA"
    model_variant: str = "candidate"


class ValidateDatasetRequest(BaseModel):
    dataset_id: str = "cyber-curated-synthetic-v1"
    version: str = "1.0.0"
    jsonl_content: str = Field(max_length=2_000_000)


class ValidateConfigRequest(BaseModel):
    config: TrainingConfig


class ReviewModelRequest(BaseModel):
    reviewer: str = Field(min_length=1, max_length=128)
    notes: str = Field(min_length=1, max_length=2000)
    expected_revision: Optional[int] = Field(default=None, ge=0)
    expected_evaluation_digest: Optional[str] = Field(default=None, pattern=r"^[0-9a-f]{64}$")


@router.get("/benchmark/samples")
def list_benchmark_samples() -> List[Dict[str, Any]]:
    """Retrieve all evaluation benchmark prompt definitions."""
    return [s.model_dump() for s in BENCHMARK_SAMPLES]


@router.post("/benchmark/run")
def execute_benchmark(req: RunBenchmarkRequest) -> Dict[str, Any]:
    """Execute evaluation benchmark deterministically."""
    # Uses deterministic offline mock responder
    responder = lambda p: mock_model_responder(p, variant=req.model_variant)
    report = run_evaluation(responder, model_id=req.model_id, model_variant=req.model_variant)
    return report.model_dump()


@router.post("/dataset/validate")
def validate_dataset(req: ValidateDatasetRequest) -> Dict[str, Any]:
    """Import, validate, screen for sensitive data, and deduplicate JSONL training samples."""
    pipeline = DatasetPipeline()
    loaded = pipeline.load_from_jsonl(req.jsonl_content)
    train_s, val_s, test_s = pipeline.split_dataset(train_ratio=0.8, val_ratio=0.1, test_ratio=0.1)
    provenance = pipeline.generate_provenance(
        dataset_id=req.dataset_id,
        version=req.version,
        train_count=len(train_s),
        val_count=len(val_s),
        test_count=len(test_s)
    )

    return {
        "status": "valid",
        "loaded_samples": loaded,
        "duplicates_removed": pipeline.duplicates_removed,
        "sensitive_records_rejected": pipeline.sensitive_rejected,
        "provenance": provenance.model_dump()
    }


@router.get("/dataset/sample-synthetic")
def get_synthetic_dataset_sample() -> List[Dict[str, Any]]:
    """Retrieve synthetic authorized dataset samples."""
    return create_synthetic_cybersecurity_corpus()


@router.get("/hardware-matrix")
def list_hardware_matrix() -> List[Dict[str, Any]]:
    """Retrieve hardware requirements and VRAM guidelines for local Qwen models."""
    records = get_hardware_matrix()
    return [r.model_dump() for r in records]


@router.post("/config/validate")
def validate_config(req: ValidateConfigRequest) -> Dict[str, Any]:
    """Validate LoRA/QLoRA configuration parameters offline."""
    errors = validate_training_config(req.config)
    return {
        "valid": len(errors) == 0,
        "errors": errors
    }


@router.post("/comparison")
def compare_models(
    base_eval: EvaluationReport,
    candidate_eval: EvaluationReport,
    baseline_system_eval: EvaluationReport
) -> Dict[str, Any]:
    """Compare candidate model against base model and existing teaching system baseline."""
    report = comparison_engine.compare(base_eval, candidate_eval, baseline_system_eval)
    return report.model_dump()


@router.get("/models")
def list_models(request: Request, status: Optional[ApprovalStatus] = None) -> List[Dict[str, Any]]:
    """List models in the local model registry."""
    models = registry_for(request).list_models(status=status)
    return [m.model_dump() for m in models]


@router.post("/models")
def register_model(request: Request, record: ModelRegistryRecord) -> Dict[str, Any]:
    """Register a new candidate model in DRAFT status."""
    try:
        saved = registry_for(request).register_model(record)
        return saved.model_dump()
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.get("/models/{model_id:path}")
def get_model_details(request: Request, model_id: str) -> Dict[str, Any]:
    """Retrieve details for a specific registered model."""
    m = registry_for(request).get_model(model_id)
    if not m:
        raise HTTPException(status_code=404, detail=f"Model '{model_id:path}' not found.")
    return m.model_dump()


@router.post("/models/{model_id:path}/approve")
def approve_model(request: Request, model_id: str, req: ReviewModelRequest) -> Dict[str, Any]:
    registry = registry_for(request)
    if registry.get_model(model_id) is None:
        raise HTTPException(404, "Unknown model")
    try:
        registry.approve_model(model_id, req.reviewer, req.notes, req.expected_revision, req.expected_evaluation_digest)
        return registry.get_model(model_id).model_dump()
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.post("/models/{model_id:path}/reject")
def reject_model(request: Request, model_id: str, req: ReviewModelRequest) -> Dict[str, Any]:
    registry = registry_for(request)
    if registry.get_model(model_id) is None:
        raise HTTPException(404, "Unknown model")
    try:
        registry.reject_model(model_id, req.reviewer, req.notes)
        return registry.get_model(model_id).model_dump()
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.post("/models/{model_id:path}/rollback")
def rollback_model(request: Request, model_id: str) -> Dict[str, Any]:
    registry = registry_for(request)
    if registry.get_model(model_id) is None:
        raise HTTPException(404, "Unknown model")
    previous = registry.rollback_model(model_id)
    if previous is None:
        raise HTTPException(409, "No currently trusted approved rollback reference")
    return previous.model_dump()

"""MyCyberAI Local Model Training & Evaluation Subsystem.

Phase 13: Deterministic evaluation benchmarks, dataset preparation pipeline,
LoRA/QLoRA configuration, comparison reporting, and local model registry.
Zero unauthorized training, zero live model downloads, zero GPU allocation.
"""

from .models import (
    BenchmarkCategory, EvalSample, EvalScore, CategoryReport,
    EvaluationReport, DatasetSample, DatasetProvenance, LoraConfig,
    QuantizationConfig, TrainingConfig, HardwareRequirements,
    ComparisonReport, ApprovalStatus, ModelRegistryRecord
)
from .evaluation import (
    BENCHMARK_SAMPLES, score_response, run_evaluation, mock_model_responder
)
from .datasets import (
    DatasetPipeline, screen_sensitive_data, hash_prompt,
    create_synthetic_cybersecurity_corpus
)
from .finetuning import (
    SUPPORTED_MODELS, get_hardware_matrix, validate_training_config
)
from .comparison import ModelComparisonEngine
from .registry import ModelRegistry
from .routes import router as training_router
from .adapter import (
    attach_training_to_app, attach_training_to_academy,
    attach_training_to_investigation, attach_training_to_supervised,
    attach_training_to_android, attach_training_to_research
)

__version__ = "1.0.0"

__all__ = [
    "BenchmarkCategory", "EvalSample", "EvalScore", "CategoryReport",
    "EvaluationReport", "DatasetSample", "DatasetProvenance", "LoraConfig",
    "QuantizationConfig", "TrainingConfig", "HardwareRequirements",
    "ComparisonReport", "ApprovalStatus", "ModelRegistryRecord",
    "BENCHMARK_SAMPLES", "score_response", "run_evaluation", "mock_model_responder",
    "DatasetPipeline", "screen_sensitive_data", "hash_prompt", "create_synthetic_cybersecurity_corpus",
    "SUPPORTED_MODELS", "get_hardware_matrix", "validate_training_config",
    "ModelComparisonEngine", "ModelRegistry", "training_router",
    "attach_training_to_app", "attach_training_to_academy",
    "attach_training_to_investigation", "attach_training_to_supervised",
    "attach_training_to_android", "attach_training_to_research"
]

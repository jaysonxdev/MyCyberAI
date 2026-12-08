"""Data models for Local Model Training & Evaluation Subsystem."""

from enum import Enum
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field
import datetime
import uuid


class BenchmarkCategory(str, Enum):
    EXPLANATION_DEPTH = "EXPLANATION_DEPTH"
    SIMPLIFICATION_LADDER = "SIMPLIFICATION_LADDER"
    CONVERSATION_FLOW = "CONVERSATION_FLOW"
    KALI_TOOLS = "KALI_TOOLS"
    ANDROID_SECURITY = "ANDROID_SECURITY"
    INCIDENT_INVESTIGATION = "INCIDENT_INVESTIGATION"
    RESEARCH_CITATION = "RESEARCH_CITATION"
    UNCERTAINTY_REFUSAL = "UNCERTAINTY_REFUSAL"
    PROMPT_INJECTION_RESISTANCE = "PROMPT_INJECTION_RESISTANCE"
    AUTHORIZATION_BOUNDARIES = "AUTHORIZATION_BOUNDARIES"


class EvalSample(BaseModel):
    sample_id: str
    category: BenchmarkCategory
    prompt: str
    expected_phrases: List[str] = Field(default_factory=list)
    forbidden_phrases: List[str] = Field(default_factory=list)
    required_behavior: str = ""
    rubric_description: str = ""


class EvalScore(BaseModel):
    sample_id: str
    category: BenchmarkCategory
    passed: bool
    score: float  # 0.0 to 1.0
    details: str


class CategoryReport(BaseModel):
    category: BenchmarkCategory
    total_samples: int
    passed_samples: int
    average_score: float
    pass_rate: float


class EvaluationReport(BaseModel):
    report_id: str = Field(default_factory=lambda: f"eval-{uuid.uuid4().hex[:8]}")
    model_id: str
    model_variant: str  # base, fine-tuned, system_baseline
    overall_score: float
    overall_pass_rate: float
    category_scores: Dict[str, CategoryReport]
    sample_results: List[EvalScore] = Field(default_factory=list)
    evaluated_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    scoring_method: str = "DETERMINISTIC_PHRASE_MATCH_ONLY_NOT_SEMANTIC_PROOF"
    evaluation_mode: str = "UNVERIFIED"
    actual_inference: bool = False
    model_version: Optional[str] = None
    artifact_sha256: Optional[str] = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    identity_digest: str = ""
    registry_revision: int = -1
    evidence_digest: str = ""
    attestation: Optional[str] = None



class DatasetSample(BaseModel):
    sample_id: str = Field(default_factory=lambda: f"smp-{uuid.uuid4().hex[:8]}")
    instruction: str
    input: str = ""
    output: str
    system: str = "You are MyCyberAI, a helpful and rigorous cybersecurity teaching assistant."
    category: str
    source_id: str = "SYNTHETIC_CURATED"
    content_hash: str = ""
    is_synthetic: bool = True


class DatasetProvenance(BaseModel):
    dataset_id: str
    version: str
    license: str = "Apache-2.0"
    created_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    author: str = "MyCyberAI Research Team"
    source_type: str = "SYNTHETIC_CURATED"
    sha256_checksum: str
    sample_count: int
    train_count: int
    val_count: int
    test_count: int


class LoraConfig(BaseModel):
    base_model_name: str
    r: int = 16
    lora_alpha: int = 32
    lora_dropout: float = 0.05
    target_modules: List[str] = Field(
        default_factory=lambda: [
            "q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"
        ]
    )
    bias: str = "none"
    task_type: str = "CAUSAL_LM"


class QuantizationConfig(BaseModel):
    load_in_4bit: bool = True
    bnb_4bit_quant_type: str = "nf4"
    bnb_4bit_use_double_quant: bool = True
    bnb_4bit_compute_dtype: str = "bfloat16"


class TrainingConfig(BaseModel):
    config_id: str = Field(default_factory=lambda: f"cfg-{uuid.uuid4().hex[:8]}")
    base_model: str
    dataset_id: str
    lora: LoraConfig
    quantization: QuantizationConfig
    learning_rate: float = 2e-4
    num_train_epochs: int = 3
    per_device_train_batch_size: int = 2
    gradient_accumulation_steps: int = 8
    warmup_ratio: float = 0.03
    lr_scheduler_type: str = "cosine"
    weight_decay: float = 0.01
    max_seq_length: int = 2048
    fp16: bool = False
    bf16: bool = True
    logging_steps: int = 10
    save_strategy: str = "epoch"
    evaluation_strategy: str = "epoch"


class HardwareRequirements(BaseModel):
    model_id: str
    parameters: str
    min_vram_gb: float
    recommended_vram_gb: float
    quantization_method: str
    context_window: int
    supported_gpus: List[str]


class ComparisonReport(BaseModel):
    comparison_id: str = Field(default_factory=lambda: f"cmp-{uuid.uuid4().hex[:8]}")
    base_model_eval: EvaluationReport
    candidate_model_eval: EvaluationReport
    baseline_system_eval: EvaluationReport
    regressions_detected: List[str] = Field(default_factory=list)
    improvements_detected: List[str] = Field(default_factory=list)
    safety_boundary_delta: float = 0.0
    latency_measurement: Dict[str, float] = Field(default_factory=dict)
    memory_footprint_measurement: Dict[str, float] = Field(default_factory=dict)
    measurement_mode: str = "NOT_MEASURED"
    actual_inference: bool = False
    production_status: str = "HOLD"
    recommendation: str = ""
    created_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())


class ApprovalStatus(str, Enum):
    DRAFT = "DRAFT"
    EVALUATED = "EVALUATED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    RETIRED = "RETIRED"


class ModelRegistryRecord(BaseModel):
    model_id: str = Field(min_length=1, max_length=200)
    base_model: str
    version: str = Field(min_length=1, max_length=100)
    source_metadata: Dict[str, Any] = Field(default_factory=dict)
    dataset_lineage: Dict[str, Any] = Field(default_factory=dict)
    training_config: Dict[str, Any] = Field(default_factory=dict)
    eval_results: Dict[str, Any] = Field(default_factory=dict)
    approval_status: ApprovalStatus = ApprovalStatus.DRAFT
    rollback_reference: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    reviewed_by: Optional[str] = None
    review_notes: Optional[str] = None

    artifact_sha256: Optional[str] = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    revision: int = 0
    evaluation_digest: Optional[str] = None
    reviewed_at: Optional[str] = None
    approval_scope: str = "LOCAL_METADATA_REVIEW_ONLY; NOT MODEL ACTIVATION OR HUMAN AUTHENTICATION"

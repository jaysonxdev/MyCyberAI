"""Parameter-Efficient Fine-Tuning (LoRA / QLoRA) Configuration & Hardware Matrix.

Provides:
- Supported Qwen model architectures and target module configurations.
- LoRA and QLoRA hyperparameter validation.
- Hardware requirements matrix across precision modes (Full, LoRA 16-bit, QLoRA 4-bit).
- Zero-execution offline configuration verification.
"""

from typing import Dict, List, Optional, Any
from .models import (
    TrainingConfig, LoraConfig, QuantizationConfig, HardwareRequirements
)


# Supported Qwen Models and Baseline Capabilities
SUPPORTED_MODELS: Dict[str, Dict[str, Any]] = {
    "Qwen/Qwen2.5-7B-Instruct": {
        "parameters": "7.61B",
        "default_context": 32768,
        "recommended_lora_r": 16,
        "recommended_lora_alpha": 32,
        "target_modules": ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        "hardware": {
            "full_tuning_vram_gb": 64.0,     # Full 16-bit requires multi-GPU or 80GB A100
            "lora_16bit_vram_gb": 20.0,     # 16-bit LoRA fits on RTX 3090 / 4090 (24GB)
            "qlora_4bit_vram_gb": 10.5      # 4-bit QLoRA fits on RTX 3060 (12GB) / RTX 4070
        }
    },
    "Qwen/Qwen2.5-14B-Instruct": {
        "parameters": "14.7B",
        "default_context": 32768,
        "recommended_lora_r": 16,
        "recommended_lora_alpha": 32,
        "target_modules": ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        "hardware": {
            "full_tuning_vram_gb": 128.0,
            "lora_16bit_vram_gb": 36.0,
            "qlora_4bit_vram_gb": 18.0      # Fits on RTX 3090 / 4090 (24GB)
        }
    },
    "Qwen/Qwen2.5-Coder-7B-Instruct": {
        "parameters": "7.61B",
        "default_context": 32768,
        "recommended_lora_r": 32,
        "recommended_lora_alpha": 64,
        "target_modules": ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        "hardware": {
            "full_tuning_vram_gb": 64.0,
            "lora_16bit_vram_gb": 20.0,
            "qlora_4bit_vram_gb": 10.5
        }
    },
    "Qwen/Qwen3.5-9B": {
        "parameters": "9.2B",
        "default_context": 32768,
        "recommended_lora_r": 16,
        "recommended_lora_alpha": 32,
        "target_modules": ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        "hardware": {
            "full_tuning_vram_gb": 80.0,
            "lora_16bit_vram_gb": 24.0,
            "qlora_4bit_vram_gb": 12.0
        }
    }
}


def get_hardware_matrix() -> List[HardwareRequirements]:
    """Retrieve comprehensive hardware requirements across supported models."""
    records: List[HardwareRequirements] = []
    for model_name, info in SUPPORTED_MODELS.items():
        hw = info["hardware"]
        # QLoRA 4-bit spec
        records.append(HardwareRequirements(
            model_id=model_name,
            parameters=info["parameters"],
            min_vram_gb=hw["qlora_4bit_vram_gb"],
            recommended_vram_gb=hw["qlora_4bit_vram_gb"] + 2.0,
            quantization_method="QLoRA 4-bit (NF4, double quant)",
            context_window=2048,
            supported_gpus=["RTX 3060 (12GB)", "RTX 4070 (12GB)", "RTX 3090 (24GB)", "RTX 4090 (24GB)", "A100 (40GB/80GB)"]
        ))
        # LoRA 16-bit spec
        records.append(HardwareRequirements(
            model_id=f"{model_name} (LoRA-16bit)",
            parameters=info["parameters"],
            min_vram_gb=hw["lora_16bit_vram_gb"],
            recommended_vram_gb=hw["lora_16bit_vram_gb"] + 4.0,
            quantization_method="LoRA 16-bit (bfloat16)",
            context_window=2048,
            supported_gpus=["RTX 3090 (24GB)", "RTX 4090 (24GB)", "A100 (40GB/80GB)"]
        ))
    return records


def validate_training_config(config: TrainingConfig) -> List[str]:
    """Validate a LoRA/QLoRA training configuration offline without launching jobs."""
    errors = []

    # Model support check
    if config.base_model not in SUPPORTED_MODELS:
        errors.append(f"Base model '{config.base_model}' is not in the configured offline architecture catalog (not certification).")

    # LoRA rank checks
    if config.lora.r < 4 or config.lora.r > 128:
        errors.append(f"LoRA rank r={config.lora.r} out of recommended range [4, 128].")

    if config.lora.lora_alpha < config.lora.r:
        errors.append(f"LoRA alpha={config.lora.lora_alpha} should be >= rank r={config.lora.r} for stable scaling.")

    if not config.lora.target_modules:
        errors.append("Target modules list cannot be empty.")

    # Learning rate checks
    if config.learning_rate <= 0 or config.learning_rate > 0.005:
        errors.append(f"Learning rate {config.learning_rate} out of safe range (0, 0.005].")

    # Sequence length checks
    if config.max_seq_length < 256 or config.max_seq_length > 8192:
        errors.append(f"Sequence length {config.max_seq_length} out of safe range [256, 8192].")

    # Quantization checks
    if config.quantization.load_in_4bit and config.quantization.bnb_4bit_quant_type != "nf4":
        errors.append("Recommended 4-bit quantization type for Qwen models is 'nf4'.")

    return errors

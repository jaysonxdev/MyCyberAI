"""Data models and policy definitions for remote inference."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

APPROVED_MODEL_TAG = "qwen2.5:7b"
CANONICAL_SETTINGS_HASH = "71a18e7cca8e127d0ce3fb0affd809f0c7b070b179b6a50f122f3949dc7f1b22"

# Bounded limits to prevent buffer bloat and resource exhaustion
MAX_PROMPT_BYTES = 64 * 1024       # 64 KB maximum prompt payload
MAX_RESPONSE_BYTES = 2 * 1024 * 1024 # 2 MB maximum response payload
DEFAULT_TIMEOUT_SECONDS = 30.0


@dataclass(frozen=True)
class InferenceRequest:
    prompt: str
    model: str = APPROVED_MODEL_TAG
    system_prompt: Optional[str] = None
    temperature: float = 0.0
    seed: int = 42
    num_ctx: int = 4096
    num_predict: int = 512
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    auth_token: Optional[str] = None

    def validate(self) -> None:
        """Validates payload bounds and model policy."""
        if (type(self.model) is not str or type(self.prompt) is not str
                or type(self.temperature) not in (float, int)
                or type(self.num_ctx) is not int or type(self.num_predict) is not int
                or type(self.timeout_seconds) not in (float, int) or type(self.seed) is not int
                or (self.system_prompt is not None and type(self.system_prompt) is not str)):
            raise ValueError("Invalid inference request field types")
        if not self.prompt or not isinstance(self.prompt, str):
            raise ValueError("Prompt must be a non-empty string")
        if len(self.prompt.encode("utf-8")) > MAX_PROMPT_BYTES:
            raise ValueError(f"Prompt exceeds maximum size limit ({MAX_PROMPT_BYTES} bytes)")
        if self.model != APPROVED_MODEL_TAG:
            raise ValueError(f"Unauthorized model '{self.model}'. Only '{APPROVED_MODEL_TAG}' is permitted.")
        if not 0.0 <= self.temperature <= 2.0:
            raise ValueError("Temperature must be between 0.0 and 2.0")
        if not (128 <= self.num_ctx <= 32768):
            raise ValueError(f"num_ctx must be between 128 and 32768, got {self.num_ctx}")
        if not (1 <= self.num_predict <= 8192):
            raise ValueError(f"num_predict must be between 1 and 8192, got {self.num_predict}")
        if not (0.1 <= self.timeout_seconds <= 600.0):
            raise ValueError(f"timeout_seconds must be between 0.1 and 600.0, got {self.timeout_seconds}")
        if not isinstance(self.seed, int) or abs(self.seed) > 2**31 - 1:
            raise ValueError(f"seed must be a valid 32-bit integer, got {self.seed}")


@dataclass(frozen=True)
class InferenceResponse:
    text: str
    model: str
    done: bool
    total_duration_ns: int = 0
    prompt_eval_count: int = 0
    eval_count: int = 0
    is_safe_data_only: bool = True  # Model output is strictly data, never executable instructions

    def to_dict(self) -> Dict[str, Any]:
        return {
            "text": self.text,
            "model": self.model,
            "done": self.done,
            "total_duration_ns": self.total_duration_ns,
            "prompt_eval_count": self.prompt_eval_count,
            "eval_count": self.eval_count,
            "is_safe_data_only": self.is_safe_data_only,
        }

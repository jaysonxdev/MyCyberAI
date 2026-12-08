"""MyCyberAI Remote Inference Module.

Provides secure, bounded inference client communication to Ollama on Windows or local host,
supporting request deadlines, payload limits, connection failure handling, and token authentication.
"""

from .client import RemoteOllamaClient, InferenceError, InferenceTimeoutError, InferenceConnectionError
from .models import APPROVED_MODEL_TAG, InferenceRequest, InferenceResponse

__all__ = [
    "RemoteOllamaClient",
    "InferenceError",
    "InferenceTimeoutError",
    "InferenceConnectionError",
    "APPROVED_MODEL_TAG",
    "InferenceRequest",
    "InferenceResponse",
]

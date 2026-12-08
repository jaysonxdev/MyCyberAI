"""Application integration adapter for Architecture B.

Experimental remote-client helper. Full application migration is not qualified.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional

from ..config import Settings
from ..inference.client import RemoteOllamaClient
from ..inference.models import APPROVED_MODEL_TAG, InferenceRequest, InferenceResponse
from .paths import PlatformPaths, get_platform_paths
from .system import is_linux

logger = logging.getLogger(__name__)


class ApplicationPlatformAdapter:
    """Bridges platform abstraction and remote inference into application settings."""

    def __init__(self, paths: Optional[PlatformPaths] = None):
        self.paths = paths or get_platform_paths()
        self._inference_client: Optional[RemoteOllamaClient] = None

    def configure_application_settings(self, base_settings: Optional[Settings] = None) -> Settings:
        """Constructs an application Settings object bound to standardized platform paths."""
        raise RuntimeError("Architecture B application integration is not qualified")

    def get_inference_client(self, auth_token: Optional[str] = None) -> RemoteOllamaClient:
        """Returns a configured remote inference client for the active host."""
        if self._inference_client is None:
            endpoint = os.getenv("MYCYBERAI_OLLAMA_ENDPOINT") or (
                "http://192.168.236.1:11434" if is_linux() and os.getenv("MYCYBERAI_ARCHITECTURE") == "B" else "http://127.0.0.1:11434"
            )
            token = auth_token or os.getenv("MYCYBERAI_OLLAMA_AUTH_TOKEN")
            self._inference_client = RemoteOllamaClient(endpoint=endpoint, auth_token=token)
        return self._inference_client


_GLOBAL_APP_ADAPTER: Optional[ApplicationPlatformAdapter] = None


def get_application_adapter() -> ApplicationPlatformAdapter:
    global _GLOBAL_APP_ADAPTER
    if _GLOBAL_APP_ADAPTER is None:
        _GLOBAL_APP_ADAPTER = ApplicationPlatformAdapter()
    return _GLOBAL_APP_ADAPTER

"""Configurable remote Ollama inference client for Architecture B.

Supports:
- Local loopback on Windows (http://127.0.0.1:11434) or cross-VM host-only (http://192.168.236.1:11434).
- Socket timeouts and bounded payloads; total deadlines and cancellation are not qualified.
- Maximum payload limits (64KB prompt, 2MB response).
- Strict separation of model text from executable instructions.
- Mandatory Bearer token authentication header for host-only reverse proxy protection.
- Fail-closed error handling with zero silent fallback to untrusted endpoints.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Optional

from .models import (
    APPROVED_MODEL_TAG,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_PROMPT_BYTES,
    MAX_RESPONSE_BYTES,
    InferenceRequest,
    InferenceResponse,
)

logger = logging.getLogger(__name__)

class _RejectRedirects(urllib.request.HTTPRedirectHandler):
    """Never forward prompts or credentials to another URL, including same-host URLs."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Inference redirects forbidden", headers, fp)


class InferenceError(RuntimeError):
    """Base exception for inference client failures."""


class InferenceTimeoutError(InferenceError):
    """Inference request exceeded deadline."""


class InferenceConnectionError(InferenceError):
    """Failed to establish connection to Ollama host."""


class InferencePayloadError(InferenceError):
    """Payload exceeded bounds or contained invalid structure."""


def _checked_endpoint(value):
    if type(value) is not str or any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError("Invalid inference endpoint")
    parsed = urllib.parse.urlsplit(value)
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid inference endpoint") from None
    if (parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment or parsed.path not in ("", "/")
            or port != 11434):
        raise ValueError("Inference requires an exact reviewed origin on port 11434")
    local = parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    if not ((local and parsed.scheme in {"http", "https"})
            or (parsed.hostname == "192.168.236.1" and parsed.scheme == "https")):
        raise ValueError("Inference endpoint is not approved; remote TLS is required")
    return value.rstrip("/"), local


def _checked_token(value, required):
    if value is None and not required:
        return None
    if (type(value) is not str or not 1 <= len(value) <= 4096
            or any(not 33 <= ord(c) <= 126 for c in value)):
        raise ValueError("A provisioned, valid gateway credential is required")
    return value


class RemoteOllamaClient:
    """Experimental client; authenticated remote gateway provisioning remains external."""

    DEFAULT_ENDPOINT = "http://127.0.0.1:11434"

    def __init__(
        self,
        endpoint: Optional[str] = None,
        auth_token: Optional[str] = None,
        default_timeout: float = DEFAULT_TIMEOUT_SECONDS,
        opener: Optional[urllib.request.OpenerDirector] = None,
    ):
        value = endpoint if endpoint is not None else (
            os.getenv("MYCYBERAI_OLLAMA_ENDPOINT") or os.getenv("OLLAMA_URL") or self.DEFAULT_ENDPOINT)
        self.endpoint, local = _checked_endpoint(value)
        token = auth_token if auth_token is not None else os.getenv("MYCYBERAI_OLLAMA_AUTH_TOKEN")
        self.auth_token = _checked_token(token, required=not local)
        if type(default_timeout) not in (float, int) or not 0.1 <= default_timeout <= 600:
            raise ValueError("Invalid inference timeout")
        self.default_timeout = default_timeout
        # Explicitly disable environment proxies; HTTPS uses Python's verified TLS default.
        self.opener = opener if opener is not None else urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _RejectRedirects())

    def generate(self, request: InferenceRequest) -> InferenceResponse:
        """Dispatches an inference request to Ollama and returns the validated response."""
        request.validate()
        endpoint, local = _checked_endpoint(self.endpoint)
        token = _checked_token(self.auth_token, required=not local)
        if request.auth_token is not None and request.auth_token != token:
            raise ValueError("Per-request credential substitution refused")

        payload = {
            "model": request.model,
            "prompt": request.prompt,
            "stream": False,
            "options": {
                "temperature": request.temperature,
                "seed": request.seed,
                "num_ctx": request.num_ctx,
                "num_predict": request.num_predict,
            },
        }
        if request.system_prompt:
            payload["system"] = request.system_prompt

        req_data = json.dumps(payload, allow_nan=False).encode("utf-8")
        if len(req_data) > MAX_PROMPT_BYTES:
            raise InferencePayloadError(f"Encoded request payload exceeds {MAX_PROMPT_BYTES} bytes")

        url = f"{endpoint}/api/generate"
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "MyCyberAI-Architecture-B-Client/1.0",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        req = urllib.request.Request(url, data=req_data, headers=headers, method="POST")

        start_time = time.monotonic()
        timeout = request.timeout_seconds or self.default_timeout

        try:
            with self.opener.open(req, timeout=timeout) as resp:
                status_code = getattr(resp, "status", 200)
                if status_code != 200:
                    raise InferenceError(f"Ollama server returned unexpected status HTTP {status_code}")

                # Read with strict upper bound to prevent response memory exhaustion
                raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw_bytes) > MAX_RESPONSE_BYTES:
                    raise InferencePayloadError(f"Response exceeded maximum limit of {MAX_RESPONSE_BYTES} bytes")

                resp_text = raw_bytes.decode("utf-8", errors="replace")
                data = json.loads(resp_text)

        except urllib.error.HTTPError as e:
            if e.code == 401 or e.code == 403:
                raise InferenceError(f"Authentication failed connecting to Ollama endpoint: HTTP {e.code}")
            elif e.code == 404:
                raise InferenceError(f"Model or endpoint not found on Ollama server: HTTP {e.code}")
            raise InferenceError(f"Ollama HTTP error {e.code}: {e.reason}")
        except (socket.timeout, urllib.error.URLError) as e:
            elapsed = time.monotonic() - start_time
            if isinstance(e, socket.timeout) or "timed out" in str(e).lower() or elapsed >= timeout:
                raise InferenceTimeoutError(f"Inference request timed out after {elapsed:.2f}s (deadline: {timeout}s)")
            raise InferenceConnectionError(f"Failed to connect to Ollama server at {self.endpoint}: {e}")
        except json.JSONDecodeError as e:
            raise InferenceError(f"Invalid JSON returned by Ollama server: {e}")

        # Validate response schema
        if not isinstance(data, dict):
            raise InferenceError("Invalid response structure from Ollama: expected JSON object")

        response_model = data.get("model")
        if not response_model or not isinstance(response_model, str):
            raise InferenceError("Response from Ollama server is missing required 'model' identity field")

        if response_model != request.model:
            raise InferenceError(
                f"Model substitution detected: expected '{request.model}', received '{response_model}'"
            )

        raw_text = data.get("response", "")
        if not isinstance(raw_text, str):
            raise InferenceError("Invalid 'response' field in Ollama payload: expected string")

        return InferenceResponse(
            text=raw_text,
            model=request.model,
            done=bool(data.get("done", True)),
            total_duration_ns=int(data.get("total_duration", 0)),
            prompt_eval_count=int(data.get("prompt_eval_count", 0)),
            eval_count=int(data.get("eval_count", 0)),
            is_safe_data_only=True,
        )

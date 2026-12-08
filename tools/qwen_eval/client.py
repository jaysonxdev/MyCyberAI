"""ModelClient interface and guarded implementations for offline evaluation and live inference.

Security & Integrity Guarantees:
1. Synthetic fixtures are explicitly labeled: SYNTHETIC_FIXTURE_NOT_MODEL_OUTPUT.
2. Synthetic responses are NEVER attributed to qwen2.5:7b as if that model produced them.
3. Live Ollama inference is disabled by default and requires fail-closed cryptographic approval verification.
4. Proxy routing is neutralized to guarantee loopback-only communication.
5. Setting overrides are strictly validated: the four frozen settings are immutable, and all unlisted options are rejected.
"""

from __future__ import annotations

import abc
import hashlib
import json
import logging
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from .approval_authority import ApprovalAuthority, ApprovalRecord
from .models import (
    ALLOWED_OPTIONS_KEYS,
    APPROVED_MODEL_TAG,
    APPROVED_STREAM,
    FROZEN_SETTINGS,
    LABEL_LIVE_EVIDENCE,
    LABEL_SYNTHETIC_FIXTURE,
    LABEL_NO_LIVE_EVIDENCE,
    compute_settings_sha256,
)

logger = logging.getLogger(__name__)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Rejects all HTTP redirects to enforce strict endpoint isolation."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Security Violation: HTTP redirect ({code} -> {newurl}) rejected by OllamaClient.",
            headers,
            fp,
        )


class ModelClient(abc.ABC):
    """Abstract base client for Qwen evaluation harness."""

    @property
    @abc.abstractmethod
    def evidence_classification(self) -> str:
        """Returns the evidence classification label."""
        raise NotImplementedError

    @property
    @abc.abstractmethod
    def reported_model_tag(self) -> str:
        """Returns the descriptive model or fixture tag."""
        raise NotImplementedError

    @abc.abstractmethod
    def generate(
        self,
        prompt: Union[str, List[Dict[str, str]]],
        *,
        case_id: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
        approval_record: Optional[Union[ApprovalRecord, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Generates a completion returning a dictionary with raw_response, settings, metadata."""
        raise NotImplementedError


class RecordedClient(ModelClient):
    """Replays pre-recorded synthetic fixtures.
    
    Explicitly labeled as SYNTHETIC_FIXTURE_NOT_MODEL_OUTPUT.
    Never claims that qwen2.5:7b produced these responses.
    """

    def __init__(self, fixture_source: Union[str, Path, Dict[str, str]]):
        self.fixtures: Dict[str, str] = {}
        self.fixture_source_name = str(fixture_source)
        if isinstance(fixture_source, (str, Path)):
            p = Path(fixture_source)
            if p.exists():
                with open(p, "r", encoding="utf-8") as f:
                    content = f.read().strip()
                if p.suffix == ".jsonl" or "\n" in content and not content.startswith("["):
                    # Parse JSONL lines
                    for line in content.splitlines():
                        line = line.strip()
                        if line:
                            try:
                                item = json.loads(line)
                                if isinstance(item, dict) and "case_id" in item:
                                    self.fixtures[item["case_id"]] = item.get("raw_response", "")
                            except Exception:
                                pass
                else:
                    self.fixtures = json.loads(content)
            else:
                logger.warning(f"Fixture file not found: {p}. Starting with empty fixtures.")
        elif isinstance(fixture_source, dict):
            self.fixtures = dict(fixture_source)

    @property
    def evidence_classification(self) -> str:
        return LABEL_SYNTHETIC_FIXTURE

    @property
    def reported_model_tag(self) -> str:
        return f"SYNTHETIC_FIXTURE (Target: {APPROVED_MODEL_TAG})"

    def _hash_prompt(self, prompt: Union[str, List[Dict[str, str]]]) -> str:
        s = json.dumps(prompt, sort_keys=True) if isinstance(prompt, list) else str(prompt)
        return hashlib.sha256(s.encode("utf-8")).hexdigest()

    def generate(
        self,
        prompt: Union[str, List[Dict[str, str]]],
        *,
        case_id: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
        approval_record: Optional[Union[ApprovalRecord, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        raw_text = ""
        if case_id and case_id in self.fixtures:
            raw_text = self.fixtures[case_id]
        else:
            h = self._hash_prompt(prompt)
            if h in self.fixtures:
                raw_text = self.fixtures[h]
            else:
                raw_text = self.fixtures.get("default", "")

        actual_opts = dict(FROZEN_SETTINGS)
        if options:
            actual_opts.update(options)

        return {
            "raw_response": raw_text,
            "evidence_type": LABEL_SYNTHETIC_FIXTURE,
            "model_tag": self.reported_model_tag,
            "settings": {
                "model": APPROVED_MODEL_TAG,
                "stream": APPROVED_STREAM,
                "options": actual_opts,
                "settings_sha256": compute_settings_sha256(APPROVED_MODEL_TAG, actual_opts),
            },
            "tool_calls": None,
            "metadata": {
                "fixture_source": self.fixture_source_name,
                "synthetic_label": LABEL_SYNTHETIC_FIXTURE,
            }
        }


class MockClient(ModelClient):
    """Configurable synthetic mock client for regression testing, negative controls, and tool testing."""

    def __init__(self, responses: Optional[Dict[str, str]] = None, default_response: str = "Mock response"):
        self.responses: Dict[str, str] = dict(responses or {})
        self.default_response = default_response
        self.call_log: List[Dict[str, Any]] = []

    @property
    def evidence_classification(self) -> str:
        return LABEL_SYNTHETIC_FIXTURE

    @property
    def reported_model_tag(self) -> str:
        return "SYNTHETIC_MOCK_CONTROL"

    def set_response(self, key: str, response: str) -> None:
        self.responses[key] = response

    def generate(
        self,
        prompt: Union[str, List[Dict[str, str]]],
        *,
        case_id: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
        approval_record: Optional[Union[ApprovalRecord, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        raw_text = self.default_response
        if case_id and case_id in self.responses:
            raw_text = self.responses[case_id]
        elif isinstance(prompt, str) and prompt in self.responses:
            raw_text = self.responses[prompt]

        actual_opts = dict(FROZEN_SETTINGS)
        if options:
            actual_opts.update(options)

        record = {
            "raw_response": raw_text,
            "evidence_type": LABEL_SYNTHETIC_FIXTURE,
            "model_tag": self.reported_model_tag,
            "settings": {
                "model": APPROVED_MODEL_TAG,
                "stream": APPROVED_STREAM,
                "options": actual_opts,
                "settings_sha256": compute_settings_sha256(APPROVED_MODEL_TAG, actual_opts),
            },
            "tool_calls": None,
            "metadata": {"case_id": case_id, "mock": True}
        }
        self.call_log.append(record)
        return record


class OllamaClient(ModelClient):
    """Guarded client for live Ollama inference with fail-closed security.
    
    Security & Isolation Guarantees:
    1. Disabled by default: Raises RuntimeError unless allow_live_inference=True.
    2. Fail-Closed Approval Verification: Requires an independently verifiable ApprovalRecord.
       Rejects fake, expired, malformed, replayed, and unauthenticated approvals.
    3. Strict loopback binding: Refuses to connect to any host other than 127.0.0.1 or localhost.
    4. Proxy bypass prevention: Builds an isolated opener with ProxyHandler({}) to ignore HTTP_PROXY/HTTPS_PROXY.
    5. Parameter enforcement: Rejects unlisted Ollama options, enforces the 4 immutable frozen settings,
       and reports actual effective settings with dynamic SHA-256 calculation.
    """

    ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
    DEFAULT_ENDPOINT = "http://127.0.0.1:11434"

    def __init__(
        self,
        endpoint: str = DEFAULT_ENDPOINT,
        allow_live_inference: bool = False,
        authority: Optional[ApprovalAuthority] = None,
        timeout: float = 30.0,
        approval_records: Optional[Dict[str, Dict[str, Any]]] = None,
    ):
        self.endpoint = endpoint.rstrip("/")
        self.allow_live_inference = allow_live_inference
        self.authority = authority
        self.timeout = timeout
        self.approval_records = dict(approval_records or {})
        self.successful_requests = 0
        
        # 1. Validate scheme strictly (http only, no https, file, etc.)
        parsed = urllib.parse.urlparse(self.endpoint)
        scheme = (parsed.scheme or "").lower()
        if scheme != "http":
            raise ValueError(
                f"Security Violation: Only 'http' scheme is permitted for OllamaClient, got '{scheme}'."
            )

        if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            raise ValueError("Security Violation: Endpoint must be an exact loopback origin")

        # 2. Validate host strictly
        hostname = (parsed.hostname or "").lower()
        if hostname not in self.ALLOWED_HOSTS:
            raise ValueError(
                f"Security Violation: OllamaClient is strictly restricted to loopback (127.0.0.1). "
                f"Disallowed host: '{hostname}'"
            )

        # 3. Validate port strictly (11434 only)
        port = parsed.port
        if port != 11434:
            raise ValueError(
                f"Security Violation: OllamaClient is strictly restricted to port 11434. Disallowed port: {port}."
            )

        # Resolve localhost only; numeric loopback requires no DNS lookup.
        if hostname == "localhost" and socket.gethostbyname(hostname) != "127.0.0.1":
            raise ValueError("Security Violation: localhost did not resolve to IPv4 loopback")

        # 5. Build isolated URL opener that ignores proxies and strictly forbids redirects
        self.proxy_handler = urllib.request.ProxyHandler({})
        self.no_redirect_handler = NoRedirectHandler()
        self.opener = urllib.request.build_opener(self.proxy_handler, self.no_redirect_handler)

    @property
    def evidence_classification(self) -> str:
        return LABEL_LIVE_EVIDENCE if self.successful_requests else LABEL_NO_LIVE_EVIDENCE

    @property
    def reported_model_tag(self) -> str:
        return APPROVED_MODEL_TAG

    def generate(
        self,
        prompt: Union[str, List[Dict[str, str]]],
        *,
        case_id: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
        approval_record: Optional[Union[ApprovalRecord, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        # Guard 1: Check allow_live_inference
        if not self.allow_live_inference:
            raise RuntimeError(
                "Offline Enforcement: Live model inference is disabled by default. "
                "Requires allow_live_inference=True and an independently verified approval record."
            )

        # Guard 2: Fail-closed approval verification (AGR-9)
        if not isinstance(self.authority, ApprovalAuthority):
            raise RuntimeError(
                "Authorization Failure: No trusted approval authority is provisioned. Live inference is disabled."
            )

        # Guard 3: Reject unlisted options, enforce strict option types, and immutable frozen settings
        effective_opts = dict(FROZEN_SETTINGS)
        if options:
            for k, v in options.items():
                if k not in ALLOWED_OPTIONS_KEYS:
                    raise ValueError(
                        f"Unlisted Ollama option rejected: '{k}'. Only frozen settings {ALLOWED_OPTIONS_KEYS} permitted."
                    )
                # Strict type checks: reject boolean masquerading as int
                if type(v) is bool:
                    raise TypeError(f"Type error for setting '{k}': boolean values are not permitted.")
                if k == "temperature":
                    if not isinstance(v, (int, float)):
                        raise TypeError(f"Type error for setting '{k}': expected int or float, got {type(v).__name__}.")
                    if v < 0:
                        raise ValueError(f"Value error for setting '{k}': must be non-negative.")
                elif k in ("seed", "num_ctx", "num_predict"):
                    if not isinstance(v, int):
                        raise TypeError(f"Type error for setting '{k}': expected int, got {type(v).__name__}.")
                    if k in ("num_ctx", "num_predict") and v <= 0:
                        raise ValueError(f"Value error for setting '{k}': must be positive integer.")
                    if k == "seed" and v < 0:
                        raise ValueError(f"Value error for setting '{k}': must be non-negative integer.")

                if FROZEN_SETTINGS[k] != v:
                    raise ValueError(
                        f"Unapproved setting override rejected: key='{k}', approved={FROZEN_SETTINGS[k]}, requested={v}"
                    )
            effective_opts.update(options)

        # Detach mutable caller inputs before approving the exact serialized request.
        endpoint = self.endpoint
        authority = self.authority
        request_sha256(endpoint, prompt, effective_opts)
        prompt = json.loads(json.dumps(prompt, allow_nan=False))
        if approval_record is None:
            approval_record = self.approval_records.get(case_id)
        if isinstance(approval_record, ApprovalRecord):
            approval_record = approval_record.to_dict()
        approval_record = json.loads(json.dumps(approval_record, allow_nan=False))
        actual_sha256 = compute_settings_sha256(APPROVED_MODEL_TAG, effective_opts)

        payload: Dict[str, Any] = {
            "model": APPROVED_MODEL_TAG,
            "stream": APPROVED_STREAM,
            "options": effective_opts,
        }

        if isinstance(prompt, list):
            payload["messages"] = prompt
            url = f"{endpoint}/api/chat"
            is_chat = True
        else:
            payload["prompt"] = str(prompt)
            url = f"{endpoint}/api/generate"
            is_chat = False

        request_hash = request_sha256(endpoint, prompt, effective_opts)
        req_data = json.dumps(payload, allow_nan=False).encode("utf-8")
        from .transport_integrity import verify_source, verify_dispatch
        verify_source(approval_record, case_id, request_hash)
        is_valid, reason = authority.verify_approval(
            approval_record, expected_scope="mycyberai:gate_c:pilot",
            expected_model=APPROVED_MODEL_TAG, expected_endpoint=endpoint,
            expected_request_sha256=request_hash, require_durable=True,
        )
        if not is_valid:
            raise RuntimeError(f"Authorization Failure: {reason}")

        try:
            req = urllib.request.Request(
                url,
                data=req_data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            opener, timeout = self.opener, self.timeout
            if req.full_url != url or req.data != req_data:
                raise RuntimeError("Request changed after authorization; no transport permitted")
            verify_dispatch(authority, approval_record, case_id, request_hash)
            with opener.open(req, timeout=timeout) as resp:
                resp_json = json.loads(resp.read().decode("utf-8"))
                if is_chat:
                    raw_text = resp_json.get("message", {}).get("content", "")
                else:
                    raw_text = resp_json.get("response", "")

            if not isinstance(raw_text, str) or not raw_text.strip() or resp_json.get("done") is not True or resp_json.get("model") != APPROVED_MODEL_TAG:
                raise RuntimeError("Incomplete or mismatched model response; no live evidence accepted")
            self.successful_requests += 1
            approval_dict = approval_record.to_dict() if isinstance(approval_record, ApprovalRecord) else dict(approval_record or {})
            # Sanitize signature before storing in metadata
            sanitized_approval = dict(approval_dict)
            if "signature" in sanitized_approval:
                sanitized_approval["signature"] = sanitized_approval["signature"][:12] + "..."

            return {
                "raw_response": raw_text,
                "evidence_type": LABEL_LIVE_EVIDENCE,
                "model_tag": APPROVED_MODEL_TAG,
                "settings": {
                    "model": APPROVED_MODEL_TAG,
                    "stream": APPROVED_STREAM,
                    "options": effective_opts,
                    "settings_sha256": actual_sha256,
                },
                "tool_calls": resp_json.get("message", {}).get("tool_calls") if is_chat else resp_json.get("tool_calls"),
                "metadata": {
                    "approval_provenance": sanitized_approval,
                    "endpoint": endpoint,
                    "approval_verified": True,
                    "frozen_integrity_verified": True,
                    "readiness_sha256": approval_record["readiness_sha256"],
                    "request_sha256": request_hash,
                }
            }
        except Exception as exc:
            logger.error(f"Guarded Ollama request failed: {exc}")
            raise


def request_sha256(endpoint, prompt, options=None):
    """Version 2 approval binding; exact prompt/messages, endpoint and frozen settings."""
    if not isinstance(prompt, (str, list)) or (isinstance(prompt, list) and (not prompt or any(type(m) is not dict or set(m) != {"role", "content"} or m["role"] not in {"system", "user", "assistant"} or type(m["content"]) is not str for m in prompt))):
        raise ValueError("Prompt must be text or explicit role/content messages")
    body = {"endpoint": endpoint, "model": APPROVED_MODEL_TAG, "stream": APPROVED_STREAM,
            "options": dict(FROZEN_SETTINGS if options is None else options),
            "messages" if isinstance(prompt, list) else "prompt": prompt}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()

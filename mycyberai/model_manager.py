"""Local Ollama Model Manager for safe, manual model discovery and selection.

Provides discovery of locally installed Ollama models, manual model selection,
metadata categorization (teaching candidates, experimental community models, fallbacks),
and persistent selection across restarts without auto-downloading.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional
import httpx
from .model_policy import RUNTIME_MODELS, ModelPolicyError, require_runtime_model


# Target model catalog
PREFERRED_TEACHING_MODEL = 'qwen3.5:9b'
EXPERIMENTAL_COMMUNITY_MODEL = 'huihui_ai/qwen3-abliterated:8b'
DEFAULT_FALLBACK_MODEL = 'qwen2.5:7b'

TARGET_MODELS: Dict[str, Dict[str, Any]] = {
    PREFERRED_TEACHING_MODEL: {
        'id': PREFERRED_TEACHING_MODEL,
        'name': PREFERRED_TEACHING_MODEL,
        'display_name': 'Qwen 3.5 9B',
        'tier': 'preferred',
        'description': 'Proposed local teaching candidate. Availability and teaching quality require independent evaluation.',
        'is_experimental': False,
        'label': 'Preferred Teaching Candidate',
    },
    EXPERIMENTAL_COMMUNITY_MODEL: {
        'id': EXPERIMENTAL_COMMUNITY_MODEL,
        'name': EXPERIMENTAL_COMMUNITY_MODEL,
        'display_name': 'Qwen 3 8B (Abliterated)',
        'tier': 'experimental',
        'description': 'Experimental community uncensored model for authorized offensive security lab analysis and defensive red-teaming.',
        'is_experimental': True,
        'label': 'Experimental Community Model',
    },
    DEFAULT_FALLBACK_MODEL: {
        'id': DEFAULT_FALLBACK_MODEL,
        'name': DEFAULT_FALLBACK_MODEL,
        'display_name': 'Qwen 2.5 7B',
        'tier': 'fallback',
        'description': 'Configured fallback candidate; installation and quality must be verified separately.',
        'is_experimental': False,
        'label': 'Standard Fallback',
    },
}

# Identifier validation regex: namespace/model:tag or model:tag (disallows directory traversal and control chars)
MODEL_ID_REGEX = re.compile(r'^(?!.*(?:\.\.|[\\;\s]))[a-zA-Z0-9_\-\.]+(/[a-zA-Z0-9_\-\.]+)?(:[a-zA-Z0-9_\-\.]+)?$')


class ModelError(Exception):
    """Base error for Model Manager operations."""
    pass


class ModelNotFoundError(ModelError):
    """Raised when an uninstalled model is requested."""
    pass


class ModelValidationError(ModelError, ValueError):
    """Raised when an invalid model identifier is provided."""
    pass


InvalidModelIdentifierError = ModelValidationError


class OllamaUnreachableError(ModelError):
    """Raised when the local Ollama service cannot be reached."""
    pass


OllamaUnavailableError = OllamaUnreachableError


class ModelBusyError(ModelError):
    """Raised when the model is busy generating another response."""
    pass


def is_experimental_model(model_name: str) -> bool:
    """Determine if a model is an experimental community model."""
    low = (model_name or '').lower()
    return (
        'abliterated' in low
        or 'uncensored' in low
        or 'huihui' in low
        or 'experimental' in low
        or 'community' in low
        or TARGET_MODELS.get(model_name, {}).get('is_experimental', False)
    )


def get_model_tier(model_name: str) -> str:
    """Get the classification tier for a model name."""
    if model_name in TARGET_MODELS:
        return TARGET_MODELS[model_name]['tier']
    if is_experimental_model(model_name):
        return 'experimental'
    return 'standard'


def get_model_label(model_name: str) -> str:
    """Get a human-readable badge label for a model."""
    if model_name in TARGET_MODELS and 'label' in TARGET_MODELS[model_name]:
        return TARGET_MODELS[model_name]['label']
    if is_experimental_model(model_name):
        return 'Experimental Community Model'
    return model_name


def validate_identifier(model_name: str) -> str:
    """Validate model identifier syntax and return the validated string."""
    if not model_name or not isinstance(model_name, str):
        raise ModelValidationError("Model name must be a non-empty string.")
    if len(model_name) > 128:
        raise ModelValidationError("Model name exceeds maximum length of 128 characters.")
    if not MODEL_ID_REGEX.fullmatch(model_name):
        raise ModelValidationError(f"Invalid model identifier format: '{model_name}'.")
    return model_name


class LocalModelManager:
    """Manages discovery, validation, and persistent manual selection of local Ollama models."""

    def __init__(self, store: Any, settings: Any, model_client: Any = None):
        self.store = store
        self.settings = settings
        self.model_client = model_client
        self._default_model = require_runtime_model(getattr(settings, 'model', DEFAULT_FALLBACK_MODEL))
        
        # Load saved selection or default
        saved = None
        if hasattr(store, 'setting'):
            saved = store.setting('active_model')
        self._active_model = require_runtime_model(self._default_model if saved is None else saved)
        
        # Synchronize model client if present
        if hasattr(self.model_client, 'active_model'):
            self.model_client.active_model = self._active_model

    @property
    def active_model(self) -> str:
        return require_runtime_model(self._active_model)

    @active_model.setter
    def active_model(self, value: str) -> None:
        value = require_runtime_model(value)
        if hasattr(self.model_client, 'active_model'):
            self.model_client.active_model = value
        self._active_model = value

    @property
    def default_model(self) -> str:
        return require_runtime_model(self._default_model)

    def validate_identifier(self, model_name: str) -> str:
        """Validate model identifier syntax."""
        return validate_identifier(model_name)

    async def list_installed_models(self) -> List[Dict[str, Any]]:
        """Query local Ollama GET /api/tags for installed models metadata."""
        url = getattr(self.settings, 'ollama_url', 'http://127.0.0.1:11434').rstrip('/') + '/api/tags'
        timeout = getattr(self.settings, 'timeout', 5.0)
        try:
            async with httpx.AsyncClient(timeout=min(timeout, 5.0), trust_env=False, follow_redirects=False) as client:
                res = await client.get(url)
                res.raise_for_status()
                data = res.json()
                if not isinstance(data,dict) or not isinstance(data.get('models'),list):raise ValueError('Invalid model list')
                for entry in data['models']:
                    if not isinstance(entry,dict) or not isinstance(entry.get('name'),str):raise ValueError('Invalid model entry')
                    validate_identifier(entry['name'])
                return data['models']
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.NetworkError) as exc:
            raise OllamaUnreachableError(
                f"Cannot connect to local Ollama service at {url}. Ensure Ollama is running on localhost."
            ) from exc
        except httpx.HTTPStatusError as exc:
            raise OllamaUnreachableError(f"Ollama returned HTTP error {exc.response.status_code}") from exc
        except Exception as exc:
            raise OllamaUnreachableError(f"Failed to query Ollama models: {str(exc)}") from exc

    async def list_installed_tags(self) -> List[str]:
        """Query local Ollama GET /api/tags for installed model names/tags."""
        models = await self.list_installed_models()
        return [m.get('name') for m in models if m.get('name')]

    async def is_model_ready(self, model_name: Optional[str] = None) -> bool:
        """Check whether a model is installed and accessible in Ollama."""
        target = require_runtime_model(self._active_model if model_name is None else model_name)
        if self.model_client is not None:
            from .ollama import Ollama
            if not isinstance(self.model_client, Ollama) and hasattr(self.model_client, 'status'):
                try:
                    import inspect
                    res = self.model_client.status()
                    return (await res) if inspect.isawaitable(res) else bool(res)
                except Exception:
                    return False
        try:
            tags = await self.list_installed_tags()
            return target in tags
        except Exception:
            return False

    async def get_overview(self) -> Dict[str, Any]:
        """Return full Model Manager status, installed models, and candidate targets."""
        ollama_ok = True
        installed_raw: List[Dict[str, Any]] = []
        error_msg = None

        try:
            installed_raw = await self.list_installed_models()
        except OllamaUnreachableError as exc:
            ollama_ok = False
            error_msg = str(exc)

        installed_names = {m.get('name') for m in installed_raw if 'name' in m}
        
        # Build installed models metadata
        installed_models = []
        for raw in installed_raw:
            name = raw.get('name', '')
            details = raw.get('details', {})
            known = TARGET_MODELS.get(name, {})
            installed_models.append({
                'id': name,
                'name': name,
                'tag': name,
                'display_name': known.get('display_name', name),
                'size_bytes': raw.get('size', 0),
                'parameter_size': details.get('parameter_size', ''),
                'quantization': details.get('quantization_level', ''),
                'quantization_level': details.get('quantization_level', ''),
                'family': details.get('family', ''),
                'details': details,
                'is_active': (name == self._active_model),
                'is_experimental': is_experimental_model(name),
                'tier': get_model_tier(name),
                'label': get_model_label(name),
                'description': known.get('description', 'Locally installed Ollama model.'),
                'runtime_allowed': name in RUNTIME_MODELS,
                'status': ('ready' if ollama_ok else 'offline') if name in RUNTIME_MODELS else 'blocked_by_policy',
            })

        # Build target catalog status
        target_catalog = []
        for target_id, info in TARGET_MODELS.items():
            is_inst = target_id in installed_names
            target_catalog.append({
                **info,
                'is_installed': is_inst,
                'is_active': (target_id == self._active_model),
                'runtime_allowed': target_id in RUNTIME_MODELS,
                'status': (('ready' if is_inst else 'not_installed') if ollama_ok else 'offline') if target_id in RUNTIME_MODELS else 'blocked_by_policy',
            })

        # Check active model status
        active_status = 'ready' if (ollama_ok and self._active_model in installed_names) else (
            'not_installed' if (ollama_ok and self._active_model not in installed_names) else 'offline'
        )

        return {
            'active_model': self._active_model,
            'default_fallback': self._default_model,
            'active_status': active_status,
            'is_experimental': is_experimental_model(self._active_model),
            'active_tier': get_model_tier(self._active_model),
            'active_label': get_model_label(self._active_model),
            'label': get_model_label(self._active_model),
            'ollama_available': ollama_ok,
            'ollama_error': error_msg,
            'installed': installed_models,
            'installed_models': installed_models,
            'candidate_catalog': target_catalog,
            'target_candidates': target_catalog,
        }

    async def select_model(self, model_name: str) -> Dict[str, Any]:
        """Manually select an installed model. Never downloads models automatically."""
        self.validate_identifier(model_name)
        try: require_runtime_model(model_name)
        except ModelPolicyError as exc: raise ModelValidationError(str(exc)) from exc
        
        # Query installed models to verify presence
        installed_names = await self.list_installed_tags()

        # Runtime eligibility requires an exact installed tag.
        matched_name = model_name if model_name in installed_names else None

        if not matched_name:
            raise ModelNotFoundError(
                f"Model '{model_name}' is not installed in local Ollama. "
                f"To install this model, execute 'ollama run {model_name}' or 'ollama pull {model_name}' in your local terminal. "
                "Automatic downloads and remote installations are disabled by policy."
            )

        prev_model = self._active_model
        # Persist first: a SQLite failure must not change the live preference.
        if hasattr(self.store,'set_setting'):self.store.set_setting('active_model',matched_name)
        self.active_model=matched_name

        return {
            'status': 'selected',
            'active_model': matched_name,
            'previous_model': prev_model,
            'is_experimental': is_experimental_model(matched_name),
            'label': get_model_label(matched_name),
            'tier': get_model_tier(matched_name),
            'message': f"Active model set to '{matched_name}'."
        }

    async def rollback_to_default(self) -> Dict[str, Any]:
        """Roll back model selection to default fallback model (qwen2.5:7b)."""
        require_runtime_model(self._default_model)
        prev_model = self._active_model
        if hasattr(self.store,'set_setting'):self.store.set_setting('active_model',self._default_model)
        self.active_model=self._default_model

        return {
            'status': 'rolled_back',
            'active_model': self._default_model,
            'previous_model': prev_model,
            'is_experimental': is_experimental_model(self._default_model),
            'label': get_model_label(self._default_model),
            'message': f"Rolled back to default fallback model '{self._default_model}'."
        }

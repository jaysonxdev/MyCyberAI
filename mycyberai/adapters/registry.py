"""Central Registry of Security Tool Adapters for MyCyberAI."""
from typing import Any

from .android_apk import AndroidApkAdapter
from .base import BaseToolAdapter
from .capa import CapaAdapter
from .ghidra import GhidraAdapter
from .volatility3 import Volatility3Adapter
from .yara_x import YaraXAdapter

_ADAPTERS: dict[str, BaseToolAdapter] = {
    "ghidra": GhidraAdapter(),
    "capa": CapaAdapter(),
    "volatility3": Volatility3Adapter(),
    "yara_x": YaraXAdapter(),
}


def get_adapter(tool_id: str) -> BaseToolAdapter | None:
    """Retrieve an adapter by tool identifier."""
    tid = tool_id.lower().strip()
    if tid == "android_apk":
        return AndroidApkAdapter()
    return _ADAPTERS.get(tid)


def list_supported_adapters() -> list[str]:
    """List tool identifiers with registered adapters."""
    return sorted(_ADAPTERS.keys())


def audit_adapter_installations() -> dict[str, dict[str, Any]]:
    """Performs a non-destructive read-only audit across all registered adapters."""
    return {tid: adapter.check_installed() for tid, adapter in _ADAPTERS.items()}

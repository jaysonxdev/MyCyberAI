"""Owner presence verification and interactive reauthentication provider."""

from __future__ import annotations

import getpass
import os
import secrets
import sys
from abc import ABC, abstractmethod
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from .system import is_linux, is_windows

_UI_REQUESTED = ContextVar("c1_owner_credential_ui", default=False)
_PRESENCE_DOUBLE: ContextVar[Optional[Any]] = ContextVar("c1_presence_double", default=None)


@contextmanager
def credential_ui_requested(enabled: bool):
    """Context manager to explicitly signal that interactive credential prompt is permitted."""
    token = _UI_REQUESTED.set(enabled is True)
    try:
        yield
    finally:
        _UI_REQUESTED.reset(token)


@contextmanager
def set_presence_double(double_func):
    """Context manager for offline testing to inject a mock presence authenticator."""
    token = _PRESENCE_DOUBLE.set(double_func)
    try:
        yield
    finally:
        _PRESENCE_DOUBLE.reset(token)


class OwnerPresenceProvider(ABC):
    """Abstract base class for interactive owner presence and reauthentication."""

    @abstractmethod
    def require_owner(self, action: str, workspace: Path, readiness_sha256: str) -> Dict[str, Any]:
        """Prompts for owner reauthentication and returns authenticated presence metadata."""
        pass


class LinuxTTYOwnerPresenceProvider(OwnerPresenceProvider):
    """Linux terminal owner presence provider using TTY password challenge and UID verification."""

    def require_owner(self, action: str, workspace: Path, readiness_sha256: str) -> Dict[str, Any]:
        double = _PRESENCE_DOUBLE.get()
        if double is not None:
            return double(action, workspace, readiness_sha256)

        if not _UI_REQUESTED.get():
            raise PermissionError("Interactive credential prompt is not permitted in this context")

        # Linux interactive authentication requires a verified native PAM/credential provider
        raise PermissionError(
            "Native Linux PAM/credential verification unprovisioned; fail-closed policy blocks unauthenticated presence"
        )


class WindowsOwnerPresenceProvider(OwnerPresenceProvider):
    """Windows owner presence provider delegating to Win32 CredUI."""

    def require_owner(self, action: str, workspace: Path, readiness_sha256: str) -> Dict[str, Any]:
        double = _PRESENCE_DOUBLE.get()
        if double is not None:
            return double(action, workspace, readiness_sha256)

        try:
            from tools.qwen_eval.owner_presence import require_owner as win_require_owner
            return win_require_owner(action, workspace, readiness_sha256)
        except ImportError:
            # Fallback if tools/qwen_eval not on path
            raise PermissionError("Windows CredUI owner presence implementation unavailable")


def get_owner_presence_provider() -> OwnerPresenceProvider:
    """Returns the appropriate owner presence provider for the host OS."""
    if is_linux():
        return LinuxTTYOwnerPresenceProvider()
    return WindowsOwnerPresenceProvider()

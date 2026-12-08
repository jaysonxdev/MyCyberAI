"""Platform-neutral secure key storage and file protection abstraction."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional

from .system import is_linux, is_windows


class SecureStorageProvider(ABC):
    """Abstract base class for cryptographic or DAC-enforced key protection at rest."""

    @abstractmethod
    def seal_key(self, secret: bytes, identity_token: str, workspace: Path, readiness_sha256: str) -> bytes:
        """Protects a 32-byte session secret for storage at rest."""
        pass

    @abstractmethod
    def unseal_key(self, protected_blob: bytes, identity_token: str, workspace: Path, readiness_sha256: str) -> bytes:
        """Unwraps a protected secret at rest into in-memory plaintext bytes."""
        pass


class LinuxPOSIXStorageProvider(SecureStorageProvider):
    """Unavailable until a reviewed, independently provisioned custody backend exists."""

    def __init__(self, custody_secret: Optional[bytes] = None):
        # Supplying bytes does not provision a trusted secret store.
        pass

    def seal_key(self, secret, identity_token, workspace, readiness_sha256):
        raise PermissionError("Linux key custody unavailable; secure provisioning required")

    def unseal_key(self, protected_blob, identity_token, workspace, readiness_sha256):
        # Legacy envelopes are untrusted; never silently decrypt, migrate or overwrite them.
        raise PermissionError("Linux key custody unavailable; legacy envelope remains unverified")


class WindowsDPAPIStorageProvider(SecureStorageProvider):
    """Windows storage security provider delegating to CryptProtectData."""

    def seal_key(self, secret: bytes, identity_token: str, workspace: Path, readiness_sha256: str) -> bytes:
        try:
            from tools.qwen_eval import key_custody
            return key_custody.seal(secret, identity_token, workspace, readiness_sha256)
        except ImportError:
            raise PermissionError("Windows DPAPI key custody implementation unavailable")

    def unseal_key(self, protected_blob: bytes, identity_token: str, workspace: Path, readiness_sha256: str) -> bytes:
        try:
            from tools.qwen_eval import key_custody
            return key_custody.unseal(protected_blob, identity_token, workspace, readiness_sha256)
        except ImportError:
            raise PermissionError("Windows DPAPI key custody implementation unavailable")


def get_secure_storage_provider() -> SecureStorageProvider:
    """Returns the appropriate secure storage provider for the host platform."""
    if is_linux():
        return LinuxPOSIXStorageProvider()
    return WindowsDPAPIStorageProvider()

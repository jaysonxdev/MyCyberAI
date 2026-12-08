"""MyCyberAI Platform Abstraction Layer.

Provides OS-neutral interfaces for system identity, file paths, credential custody,
storage security, and process/network monitoring across Linux (Kali) and Windows.
"""

from .system import (
    PlatformType,
    get_platform_type,
    is_linux,
    is_windows,
    PlatformInfo,
    get_platform_info,
)
from .paths import PlatformPaths, get_platform_paths
from .identity import ServiceIdentity, get_current_identity
from .credentials import OwnerPresenceProvider, get_owner_presence_provider
from .storage_security import SecureStorageProvider, get_secure_storage_provider
from .process_monitor import ProcessMonitor, get_process_monitor
from .adapter import ApplicationPlatformAdapter, get_application_adapter

__all__ = [
    "ApplicationPlatformAdapter",
    "get_application_adapter",
    "PlatformType",
    "get_platform_type",
    "is_linux",
    "is_windows",
    "PlatformInfo",
    "get_platform_info",
    "PlatformPaths",
    "get_platform_paths",
    "ServiceIdentity",
    "get_current_identity",
    "OwnerPresenceProvider",
    "get_owner_presence_provider",
    "SecureStorageProvider",
    "get_secure_storage_provider",
    "ProcessMonitor",
    "get_process_monitor",
]

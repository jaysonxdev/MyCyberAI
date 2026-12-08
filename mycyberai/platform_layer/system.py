"""OS platform discovery and capability probing."""

from __future__ import annotations

import enum
import os
import platform
import sys
from dataclasses import dataclass
from typing import Optional


class PlatformType(str, enum.Enum):
    LINUX = "linux"
    WINDOWS = "windows"
    OTHER = "other"


def get_platform_type() -> PlatformType:
    """Returns the detected operating system category."""
    if sys.platform.startswith("linux"):
        return PlatformType.LINUX
    elif sys.platform == "win32" or os.name == "nt":
        return PlatformType.WINDOWS
    return PlatformType.OTHER


def is_linux() -> bool:
    """Returns True if running on Linux."""
    return get_platform_type() == PlatformType.LINUX


def is_windows() -> bool:
    """Returns True if running on Windows."""
    return get_platform_type() == PlatformType.WINDOWS


@dataclass(frozen=True)
class PlatformInfo:
    platform_type: PlatformType
    os_name: str
    release: str
    architecture: str
    python_version: str
    hostname: str
    is_kali_linux: bool = False
    is_vmware_guest: bool = False

    def to_dict(self) -> dict:
        return {
            "platform_type": self.platform_type.value,
            "os_name": self.os_name,
            "release": self.release,
            "architecture": self.architecture,
            "python_version": self.python_version,
            "hostname": self.hostname,
            "is_kali_linux": self.is_kali_linux,
            "is_vmware_guest": self.is_vmware_guest,
        }


def _check_kali_linux() -> bool:
    """Checks whether the system is Kali Linux by reading /etc/os-release."""
    if not is_linux():
        return False
    try:
        os_release = "/etc/os-release"
        if os.path.exists(os_release):
            with open(os_release, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read().lower()
                return "kali" in content
    except Exception:
        pass
    return False


def _check_vmware_guest() -> bool:
    """Checks if running inside a VMware virtual machine."""
    if not is_linux():
        return False
    try:
        # Check DMI product name or systemd-detect-virt
        dmi_path = "/sys/class/dmi/id/product_name"
        if os.path.exists(dmi_path):
            with open(dmi_path, "r", encoding="utf-8", errors="ignore") as f:
                return "vmware" in f.read().lower()
    except Exception:
        pass
    return False


def get_platform_info() -> PlatformInfo:
    """Returns full platform diagnostic metadata."""
    ptype = get_platform_type()
    return PlatformInfo(
        platform_type=ptype,
        os_name=platform.system(),
        release=platform.release(),
        architecture=platform.machine(),
        python_version=platform.python_version(),
        hostname=platform.node(),
        is_kali_linux=_check_kali_linux(),
        is_vmware_guest=_check_vmware_guest(),
    )

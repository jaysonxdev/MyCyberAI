"""Process identity, privilege checking, and service account boundaries."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from typing import Optional

from .system import is_linux, is_windows


@dataclass(frozen=True)
class ServiceIdentity:
    user_name: str
    user_id: str  # UID as string on Linux, SID on Windows
    group_id: str  # GID as string on Linux, Primary Group SID on Windows
    is_privileged: bool  # True if root (Linux) or elevated Administrator (Windows)
    is_dedicated_service_user: bool  # True if running as dedicated service account (e.g. mycyberai_svc)

    def to_dict(self) -> dict:
        return {
            "user_name": self.user_name,
            "user_id": self.user_id,
            "group_id": self.group_id,
            "is_privileged": self.is_privileged,
            "is_dedicated_service_user": self.is_dedicated_service_user,
        }


def get_current_identity() -> ServiceIdentity:
    """Returns the current execution identity with OS-specific security attributes."""
    if is_linux():
        uid = os.getuid()
        gid = os.getgid()
        try:
            import pwd
            user_name = pwd.getpwuid(uid).pw_name
        except Exception:
            user_name = os.getenv("USER", f"uid_{uid}")

        is_root = (uid == 0)
        is_svc = user_name in {"mycyberai_svc", "mycyberai"}

        return ServiceIdentity(
            user_name=user_name,
            user_id=str(uid),
            group_id=str(gid),
            is_privileged=is_root,
            is_dedicated_service_user=is_svc,
        )
    elif is_windows():
        user_name = os.getenv("USERNAME", "unknown_user")
        # Query Windows SID if ctypes available
        sid = "S-1-5-UNKNOWN"
        is_admin = False
        try:
            import ctypes
            # Check for Administrator elevation
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            # Attempt to resolve process token SID
            try:
                from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
                sid = WindowsIntegrity().identity().get("sid", sid)
            except Exception:
                sid = f"S-1-5-21-{user_name}"
        except Exception:
            pass

        return ServiceIdentity(
            user_name=user_name,
            user_id=sid,
            group_id="S-1-5-None",
            is_privileged=is_admin,
            is_dedicated_service_user=False,
        )
    else:
        return ServiceIdentity(
            user_name="unknown",
            user_id="0",
            group_id="0",
            is_privileged=False,
            is_dedicated_service_user=False,
        )

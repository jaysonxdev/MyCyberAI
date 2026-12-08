"""Platform-specific path resolution and directory management."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .system import is_windows, is_linux


@dataclass(frozen=True)
class PlatformPaths:
    root_dir: Path
    data_dir: Path
    run_dir: Path
    log_dir: Path
    auth_dir: Path
    ipc_socket_path: Path
    default_database_path: Path

    def ensure_directories(self, mode: int = 0o700) -> None:
        """Ensures all standard platform directories exist with restricted permissions."""
        for d in (self.data_dir, self.run_dir, self.log_dir, self.auth_dir):
            d.mkdir(parents=True, exist_ok=True)
            if is_linux():
                os.chmod(d, mode)


def get_platform_paths(custom_root: Optional[Path] = None) -> PlatformPaths:
    """Returns standardized platform paths based on operating system and environment."""
    if custom_root is not None:
        base = Path(custom_root).resolve()
    elif "MYCYBERAI_DATA_DIR" in os.environ:
        base = Path(os.environ["MYCYBERAI_DATA_DIR"]).resolve()
    elif is_windows():
        local_app_data = os.getenv("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
        base = Path(local_app_data) / "mycyberai"
    else:
        # Standard Linux user or service base
        xdg_data_home = os.getenv("XDG_DATA_HOME")
        if xdg_data_home:
            base = Path(xdg_data_home) / "mycyberai"
        else:
            base = Path.home() / ".mycyberai"

    data_dir = base / "data"
    log_dir = base / "logs"
    auth_dir = base / "auth"

    if is_linux():
        # Prefer XDG_RUNTIME_DIR or /run/user/<uid>/mycyberai for volatile IPC sockets
        xdg_runtime = os.getenv("XDG_RUNTIME_DIR")
        if xdg_runtime:
            run_dir = Path(xdg_runtime) / "mycyberai"
        else:
            run_dir = base / "run"
        ipc_socket = run_dir / "mycyberai.sock"
    else:
        run_dir = base / "run"
        ipc_socket = run_dir / "mycyberai.ipc"

    return PlatformPaths(
        root_dir=base,
        data_dir=data_dir,
        run_dir=run_dir,
        log_dir=log_dir,
        auth_dir=auth_dir,
        ipc_socket_path=ipc_socket,
        default_database_path=data_dir / "chats.sqlite3",
    )

"""Linux cgroups v2 resource governance and deterministic termination.

Provides an interface for cgroups v2 task isolation on Linux systems,
enabling resource bounds, metric reporting, and atomic subtree termination
via cgroup.kill, with clean fallback when cgroups v2 is not mounted.
"""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

DEFAULT_CGROUP_ROOT = Path("/sys/fs/cgroup")


class CgroupV2Manager:
    """Manages cgroups v2 task hierarchy, limits, and atomic containment."""

    def __init__(self, root_path: Optional[Path] = None):
        self._root = Path(root_path) if root_path else DEFAULT_CGROUP_ROOT
        self._available = self._detect_cgroups_v2()
        self._base_path: Optional[Path] = None
        if self._available:
            self._base_path = self._root / "mycyberai"

    def _detect_cgroups_v2(self) -> bool:
        """Detect whether cgroups v2 unified hierarchy is mounted and usable."""
        if not self._root.exists() or not self._root.is_dir():
            return False
        controllers_file = self._root / "cgroup.controllers"
        return controllers_file.exists() and controllers_file.is_file()

    @property
    def is_available(self) -> bool:
        """Returns True if cgroups v2 is supported on this host."""
        return self._available

    def initialize_base(self) -> bool:
        """Create the base cgroup slice for MyCyberAI if possible."""
        if not self._available or not self._base_path:
            return False
        try:
            self._base_path.mkdir(parents=True, exist_ok=True)
            return True
        except (PermissionError, OSError) as e:
            logger.debug("Failed to create base cgroup directory %s: %s", self._base_path, e)
            return False

    def create_task_scope(self, task_id: str) -> Optional[Path]:
        """Create an ephemeral leaf cgroup scope for an isolated worker execution."""
        if not self._available:
            return None
        scope_dir = (self._base_path or self._root) / f"task_{task_id}"
        try:
            scope_dir.mkdir(parents=True, exist_ok=True)
            return scope_dir
        except (PermissionError, OSError) as e:
            logger.debug("Cannot create task cgroup scope %s: %s", scope_dir, e)
            return None

    def attach_process(self, scope_path: Path, pid: int) -> bool:
        """Attach process PID to the task cgroup scope."""
        if not scope_path.exists():
            return False
        procs_file = scope_path / "cgroup.procs"
        try:
            with open(procs_file, "w", encoding="ascii") as f:
                f.write(f"{pid}\n")
            return True
        except (PermissionError, OSError) as e:
            logger.debug("Cannot attach pid %d to %s: %s", pid, procs_file, e)
            return False

    def list_pids(self, scope_path: Path) -> List[int]:
        """List all process IDs currently belonging to the cgroup scope."""
        if not scope_path.exists():
            return []
        procs_file = scope_path / "cgroup.procs"
        if not procs_file.exists():
            return []
        try:
            with open(procs_file, "r", encoding="ascii") as f:
                return [int(line.strip()) for line in f if line.strip().isdigit()]
        except (PermissionError, OSError):
            return []

    def kill_scope(self, scope_path: Path) -> bool:
        """Deterministically terminate all processes in the cgroup scope via cgroup.kill."""
        if not scope_path.exists():
            return True

        kill_file = scope_path / "cgroup.kill"
        if kill_file.exists():
            try:
                with open(kill_file, "w", encoding="ascii") as f:
                    f.write("1\n")
                return True
            except (PermissionError, OSError) as e:
                logger.debug("cgroup.kill write failed for %s: %s", scope_path, e)

        # Fallback to manual PID SIGKILL if cgroup.kill is unavailable
        pids = self.list_pids(scope_path)
        killed_any = False
        import signal
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
                killed_any = True
            except (ProcessLookupError, PermissionError, OSError):
                pass
        return killed_any or len(pids) == 0

    def read_metrics(self, scope_path: Path) -> Dict[str, int]:
        """Read resource utilization metrics from cgroup controllers."""
        metrics: Dict[str, int] = {}
        if not scope_path.exists():
            return metrics

        mem_current = scope_path / "memory.current"
        if mem_current.exists():
            try:
                metrics["memory_bytes"] = int(mem_current.read_text().strip())
            except (ValueError, OSError):
                pass

        cpu_stat = scope_path / "cpu.stat"
        if cpu_stat.exists():
            try:
                for line in cpu_stat.read_text().splitlines():
                    parts = line.strip().split()
                    if len(parts) == 2 and parts[0] == "usage_usec" and parts[1].isdigit():
                        metrics["cpu_usage_usec"] = int(parts[1])
            except (ValueError, OSError):
                pass

        return metrics

    def cleanup_scope(self, scope_path: Path) -> bool:
        """Remove the ephemeral task cgroup directory."""
        if not scope_path.exists():
            return True
        try:
            scope_path.rmdir()
            return True
        except (PermissionError, OSError) as e:
            logger.debug("Failed to rmdir scope %s: %s", scope_path, e)
            return False


_GLOBAL_CGROUP_MGR: Optional[CgroupV2Manager] = None


def get_cgroup_manager() -> CgroupV2Manager:
    global _GLOBAL_CGROUP_MGR
    if _GLOBAL_CGROUP_MGR is None:
        _GLOBAL_CGROUP_MGR = CgroupV2Manager()
    return _GLOBAL_CGROUP_MGR

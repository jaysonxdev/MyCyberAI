"""Worker task/result contracts. Real dispatch remains disabled pending qualification."""

from .catalog import ToolCatalog, get_default_catalog, ToolSpec
from .cgroups import CgroupV2Manager, get_cgroup_manager
from .supervisor import (
    WorkerSupervisor,
    WorkerTask,
    WorkerResult,
    WorkerStatus,
    WorkerSecurityError,
    WorkerTimeoutError,
)

__all__ = [
    "ToolCatalog",
    "get_default_catalog",
    "ToolSpec",
    "CgroupV2Manager",
    "get_cgroup_manager",
    "WorkerSupervisor",
    "WorkerTask",
    "WorkerResult",
    "WorkerStatus",
    "WorkerSecurityError",
    "WorkerTimeoutError",
]

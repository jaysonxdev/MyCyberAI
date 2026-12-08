"""Worker Supervisor providing bounded process lifecycle management, sandboxing, and cancellation."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


# Max output capture limit (5 MB) to prevent out-of-memory denial of service
MAX_OUTPUT_CAPTURE_BYTES = 5 * 1024 * 1024


class WorkerStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    REJECTED = "rejected"


class WorkerSecurityError(Exception):
    """Raised when a task violates worker security policy or catalog rules."""
    pass


class WorkerTimeoutError(Exception):
    """Raised when worker execution exceeds configured deadline."""
    pass


@dataclass
class WorkerTask:
    tool_name: str
    args: List[str]
    task_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timeout_seconds: Optional[float] = None
    cwd: Optional[str] = None
    env_overrides: Optional[Dict[str, str]] = None
    authorization_token: Optional[str] = None


@dataclass
class WorkerResult:
    task_id: str
    status: WorkerStatus
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    duration_seconds: float = 0.0
    metrics: Dict[str, Any] = field(default_factory=dict)
    error_message: Optional[str] = None


class WorkerSupervisor:
    """Real dispatch is disabled until native authorization and containment qualify."""

    def __init__(self, catalog=None, cgroup_manager=None, allow_network=False,
                 auth_verifier=None):
        # Caller-provided callbacks and catalog entries do not establish authority.
        pass

    def run_task(self, task: WorkerTask) -> WorkerResult:
        return WorkerResult(
            task_id=task.task_id,
            status=WorkerStatus.REJECTED,
            error_message=("Real worker execution disabled: independently verified "
                           "task authority and native containment are not provisioned"),
        )

    def cancel_task(self, task_id: str) -> bool:
        # This implementation never owns a running process.
        return False

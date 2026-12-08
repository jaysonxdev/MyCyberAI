"""Base Tool Adapter Interface for MyCyberAI Security Tool Integrations.

Enforces zero-trust boundaries:
- Simulated responses only (until separately authorized)
- Explicit input validation and argument schema enforcement
- Fixture path confinement within disposable sandboxes
- Clear distinction between simulated outputs and live execution
- Non-destructive read-only installation auditing
"""
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
import time
from typing import Any


class AdapterMode(str, Enum):
    SIMULATION_ONLY = "SIMULATION_ONLY"
    SUPERVISED_STAGED = "SUPERVISED_STAGED"


@dataclass(frozen=True)
class ToolExecutionResult:
    tool_id: str
    command: list[str]
    exit_code: int
    stdout: str
    stderr: str
    simulated: bool
    execution_time_ms: float
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class BaseToolAdapter(ABC):
    """Abstract base class for all MyCyberAI security tool adapters."""

    def __init__(self, tool_id: str, name: str, mode: AdapterMode = AdapterMode.SIMULATION_ONLY):
        self.tool_id = tool_id
        self.name = name
        self.mode = mode

    @abstractmethod
    def validate_command(self, argv: list[str], fixture_files: list[str] | None = None) -> None:
        """Validates command arguments against strict schema. Raises ValueError if invalid."""
        pass

    @abstractmethod
    def execute(self, argv: list[str], fixture_files: list[str] | None = None) -> ToolExecutionResult:
        """Executes the tool in simulated mode, producing deterministic labeled output."""
        pass

    @abstractmethod
    def check_installed(self) -> dict[str, Any]:
        """Performs a non-destructive read-only check for local binary or package presence."""
        pass

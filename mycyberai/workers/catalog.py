"""Explicit command allowlists and structured parameter validation for worker execution."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

# Shell metacharacters strictly disallowed in structured argument arrays
DISALLOWED_ARGUMENT_PATTERN = re.compile(r"[;&|`$<>\n\r\x00]")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    executable_names: Tuple[str, ...]
    default_timeout_seconds: float = 60.0
    max_timeout_seconds: float = 300.0
    allowed_flags: Tuple[str, ...] = field(default_factory=tuple)
    requires_network: bool = False
    is_synthetic_test_tool: bool = False


class ToolCatalog:
    """Manages the strict allowlist of tools and synthetic workers permitted for execution."""

    def __init__(self, allow_synthetic_tools: bool = True):
        self._tools: Dict[str, ToolSpec] = {}
        self._register_standard_tools()
        if allow_synthetic_tools:
            self._register_synthetic_tools()

    def _register_standard_tools(self) -> None:
        standard_specs = [
            ToolSpec(
                name="nmap",
                description="Network port and vulnerability scanner",
                executable_names=("nmap", "/usr/bin/nmap"),
                default_timeout_seconds=120.0,
                max_timeout_seconds=300.0,
                requires_network=True,
            ),
            ToolSpec(
                name="nikto",
                description="Web server vulnerability scanner",
                executable_names=("nikto", "/usr/bin/nikto"),
                default_timeout_seconds=180.0,
                max_timeout_seconds=300.0,
                requires_network=True,
            ),
            ToolSpec(
                name="tshark",
                description="Terminal packet capture analyzer",
                executable_names=("tshark", "/usr/bin/tshark"),
                default_timeout_seconds=60.0,
                max_timeout_seconds=180.0,
                requires_network=True,
            ),
            ToolSpec(
                name="sqlmap",
                description="SQL injection detection scanner",
                executable_names=("sqlmap", "/usr/bin/sqlmap"),
                default_timeout_seconds=180.0,
                max_timeout_seconds=300.0,
                requires_network=True,
            ),
            ToolSpec(
                name="gobuster",
                description="Directory/DNS brute-force scanner",
                executable_names=("gobuster", "/usr/bin/gobuster"),
                default_timeout_seconds=120.0,
                max_timeout_seconds=300.0,
                requires_network=True,
            ),
            ToolSpec(
                name="yara",
                description="Malware identification pattern matcher",
                executable_names=("yara", "/usr/bin/yara"),
                default_timeout_seconds=60.0,
                max_timeout_seconds=180.0,
                requires_network=False,
            ),
            ToolSpec(
                name="capa",
                description="Executable capability analyzer",
                executable_names=("capa", "/usr/bin/capa"),
                default_timeout_seconds=120.0,
                max_timeout_seconds=300.0,
                requires_network=False,
            ),
        ]
        for s in standard_specs:
            self._tools[s.name] = s

    def _register_synthetic_tools(self) -> None:
        synthetic_specs = [
            ToolSpec(
                name="python",
                description="Synthetic test worker runtime",
                executable_names=("python", "python3", sys_executable()),
                default_timeout_seconds=30.0,
                max_timeout_seconds=60.0,
                is_synthetic_test_tool=True,
            ),
            ToolSpec(
                name="echo",
                description="Synthetic echo worker",
                executable_names=("echo", "/bin/echo", "/usr/bin/echo"),
                default_timeout_seconds=10.0,
                max_timeout_seconds=30.0,
                is_synthetic_test_tool=True,
            ),
            ToolSpec(
                name="sleep",
                description="Synthetic sleep worker for cancellation tests",
                executable_names=("sleep", "/bin/sleep", "/usr/bin/sleep"),
                default_timeout_seconds=30.0,
                max_timeout_seconds=60.0,
                is_synthetic_test_tool=True,
            ),
            ToolSpec(
                name="cat",
                description="Synthetic reader worker",
                executable_names=("cat", "/bin/cat", "/usr/bin/cat"),
                default_timeout_seconds=10.0,
                max_timeout_seconds=30.0,
                is_synthetic_test_tool=True,
            ),
        ]
        for s in synthetic_specs:
            self._tools[s.name] = s

    def get_tool(self, name: str) -> Optional[ToolSpec]:
        """Returns the ToolSpec for a given tool name, or None if not registered."""
        return self._tools.get(name.lower())

    def register_tool(self, spec: ToolSpec) -> None:
        """Register a new or custom tool specification into the catalog."""
        self._tools[spec.name.lower()] = spec

    def validate_arguments(self, spec: ToolSpec, args: List[str]) -> None:
        """Validates that arguments are safe and well-formed for the given tool spec."""
        self.validate_command(spec.name, args)

    def validate_command(self, tool_name: str, args: List[str]) -> ToolSpec:
        """Validates that a tool is on the allowlist and all arguments are structured and safe."""
        spec = self.get_tool(tool_name)
        if spec is None:
            raise PermissionError(f"Tool '{tool_name}' is not in the registered command allowlist.")

        if not isinstance(args, list):
            raise ValueError(f"Arguments for '{tool_name}' must be provided as a structured list, not a string.")

        for idx, arg in enumerate(args):
            if not isinstance(arg, str):
                raise ValueError(f"Argument #{idx} must be a string, got {type(arg).__name__}")
            if len(arg) > 4096:
                raise ValueError(f"Argument #{idx} exceeds maximum allowed length of 4096 characters.")
            if DISALLOWED_ARGUMENT_PATTERN.search(arg):
                raise ValueError(
                    f"Argument #{idx} contains illegal shell control characters: '{arg}'"
                )

        if tool_name.lower() == "python":
            combined = " ".join(args).lower()
            if "socket" in combined or "urllib" in combined or "http" in combined or "requests" in combined:
                if not spec.requires_network:
                    raise PermissionError("Network/socket operations disallowed in sandboxed python execution")

        return spec


def sys_executable() -> str:
    import sys
    return sys.executable


_DEFAULT_CATALOG = ToolCatalog(allow_synthetic_tools=False)


def get_default_catalog() -> ToolCatalog:
    return _DEFAULT_CATALOG

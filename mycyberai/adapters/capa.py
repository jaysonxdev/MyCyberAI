"""Mandiant capa Executable Capability Identification Adapter.

Simulation-only adapter for Mandiant capa.
Validates capability analysis arguments, enforces fixture containment,
and outputs deterministic simulated MITRE ATT&CK capability matches without executing native host binaries.
"""
from pathlib import Path
import shutil
import time
from typing import Any

from .base import AdapterMode, BaseToolAdapter, ToolExecutionResult

ALLOWED_CAPA_FLAGS = frozenset({
    "-v", "-vv", "-j", "--json", "-q", "--quiet", "--color=never",
})


class CapaAdapter(BaseToolAdapter):
    """Adapter for Mandiant capa capability detection engine."""

    def __init__(self, mode: AdapterMode = AdapterMode.SIMULATION_ONLY):
        super().__init__(tool_id="capa", name="capa", mode=mode)

    def validate_command(self, argv: list[str], fixture_files: list[str] | None = None) -> None:
        """Validates capa command arguments against strict schema."""
        if not argv:
            raise ValueError("capa command cannot be empty")

        bin_name = Path(argv[0]).name.lower()
        if bin_name not in ("capa", "capa.exe"):
            raise ValueError(f"Invalid capa binary name: {argv[0]}")

        target_file = None
        for arg in argv[1:]:
            arg_lower = arg.lower()
            if arg.startswith("-"):
                if arg_lower not in ALLOWED_CAPA_FLAGS:
                    raise ValueError(f"Disallowed capa flag: '{arg}'")
            else:
                if target_file is not None:
                    raise ValueError(f"Multiple targets specified in capa command: '{target_file}' and '{arg}'")
                target_file = arg

        if not target_file:
            raise ValueError("capa requires an input target binary file")

        if ".." in target_file or target_file.startswith(("/", "\\")):
            raise ValueError(f"Path traversal detected in capa target: {target_file}")

        if fixture_files is not None:
            base_name = Path(target_file).name
            allowed_names = {Path(f).name for f in fixture_files}
            if base_name not in allowed_names and target_file not in fixture_files:
                raise ValueError(f"Target file '{target_file}' is not an approved fixture: {fixture_files}")

    def execute(self, argv: list[str], fixture_files: list[str] | None = None) -> ToolExecutionResult:
        """Produces deterministic simulated capability detection results."""
        self.validate_command(argv, fixture_files)

        target_file = [a for a in argv[1:] if not a.startswith("-")][0]
        sample_name = Path(target_file).name

        simulated_stdout = (
            "[SIMULATED OUTPUT - NOT EXECUTED]\n"
            f"target: {sample_name}\n"
            "md5:    4b18c6e987c12f0e34a6bc992d91b8d2\n"
            "sha1:   d7a8fbb307d7809469ca9abcb0082e4f8d5651e7\n"
            "sha256: 7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069\n"
            "os:     linux\n"
            "format: elf\n"
            "arch:   amd64\n\n"
            "ATT&CK Tactic           ATT&CK Technique\n"
            "----------------------  --------------------------------------------------\n"
            "DEFENSE EVASION         Obfuscated Files or Information [T1027]\n"
            "DISCOVERY               System Information Discovery [T1082]\n\n"
            "MBC Objective           MBC Behavior\n"
            "----------------------  --------------------------------------------------\n"
            "ANTI-BEHAVIORAL ANALYSIS Virtual Machine Detection [B0009]\n\n"
            "Capability                                      Namespace\n"
            "----------------------------------------------  ----------------------------------\n"
            "check for software breakpoints                  anti-analysis/anti-debugging\n"
            "contain loop                                    data-manipulation/encoding\n"
            "print debug messages                            host-interaction/log\n"
            "inspect environment variables                   host-interaction/os\n"
        )

        return ToolExecutionResult(
            tool_id=self.tool_id,
            command=argv,
            exit_code=0,
            stdout=simulated_stdout,
            stderr="",
            simulated=True,
            execution_time_ms=14.2,
            details={
                "tool": "capa",
                "sample": sample_name,
                "mitre_tactics": ["DEFENSE EVASION", "DISCOVERY"],
                "capabilities_matched": 4,
            },
        )

    def check_installed(self) -> dict[str, Any]:
        """Read-only check for local capa installation and python package presence."""
        bin_path = shutil.which("capa")
        py_pkg = False
        try:
            import capa  # type: ignore # noqa: F401
            py_pkg = True
        except ImportError:
            pass

        missing = []
        if not bin_path and not py_pkg:
            missing.append("capa package (pip install flare-capa or release binary)")
            missing.append("capa-rules signature set")

        return {
            "tool_id": self.tool_id,
            "installed": bool(bin_path or py_pkg),
            "binary_path": bin_path,
            "python_package_available": py_pkg,
            "version": None,
            "missing_dependencies": missing,
            "readiness": "SIMULATION_READY",
        }

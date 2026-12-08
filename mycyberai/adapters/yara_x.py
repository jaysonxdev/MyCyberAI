"""VirusTotal YARA-X Rust Pattern Matching Adapter.

Simulation-only adapter for YARA-X.
Validates pattern matching CLI arguments, enforces fixture containment,
and outputs deterministic simulated rule matches without executing host binaries.
"""
from pathlib import Path
import shutil
import time
from typing import Any

from .base import AdapterMode, BaseToolAdapter, ToolExecutionResult

ALLOWED_YARA_X_SUBCOMMANDS = frozenset({"scan", "compile", "check"})
ALLOWED_YARA_X_FLAGS = frozenset({
    "-s", "--print-strings", "-m", "--print-meta", "-c", "--count",
    "-t", "--tag", "-e", "--fast-mode",
})


class YaraXAdapter(BaseToolAdapter):
    """Adapter for VirusTotal YARA-X modern Rust pattern-matching engine."""

    def __init__(self, mode: AdapterMode = AdapterMode.SIMULATION_ONLY):
        super().__init__(tool_id="yara_x", name="YARA-X", mode=mode)

    def validate_command(self, argv: list[str], fixture_files: list[str] | None = None) -> None:
        """Validates YARA-X command arguments against strict schema."""
        if not argv:
            raise ValueError("yara-x command cannot be empty")

        bin_name = Path(argv[0]).name.lower()
        if bin_name not in ("yr", "yara-x", "yr.exe", "yara-x.exe"):
            raise ValueError(f"Invalid yara-x binary name: {argv[0]}")

        if len(argv) < 2:
            raise ValueError("yara-x requires a subcommand (scan, compile, check)")

        subcommand = argv[1].lower()
        if subcommand not in ALLOWED_YARA_X_SUBCOMMANDS:
            raise ValueError(f"Unsupported YARA-X subcommand '{subcommand}': must be one of {sorted(ALLOWED_YARA_X_SUBCOMMANDS)}")

        positional = []
        for arg in argv[2:]:
            arg_lower = arg.lower()
            if arg.startswith("-"):
                if arg_lower not in ALLOWED_YARA_X_FLAGS:
                    raise ValueError(f"Disallowed YARA-X flag: '{arg}'")
            else:
                positional.append(arg)

        if subcommand == "scan":
            if len(positional) < 2:
                raise ValueError("YARA-X scan requires <rules_file> and <target> arguments")
            rules_file, target_file = positional[0], positional[1]

            for f in (rules_file, target_file):
                if ".." in f or f.startswith(("/", "\\")):
                    raise ValueError(f"Path traversal detected in parameter: {f}")

            if fixture_files is not None:
                allowed_names = {Path(f).name for f in fixture_files}
                for f in (rules_file, target_file):
                    if Path(f).name not in allowed_names and f not in fixture_files:
                        raise ValueError(f"File '{f}' is not an approved fixture: {fixture_files}")

    def execute(self, argv: list[str], fixture_files: list[str] | None = None) -> ToolExecutionResult:
        """Produces deterministic simulated YARA-X rule matches."""
        self.validate_command(argv, fixture_files)

        subcommand = argv[1].lower()
        positional = [a for a in argv[2:] if not a.startswith("-")]

        rules_name = Path(positional[0]).name if len(positional) > 0 else "rules.yar"
        target_name = Path(positional[1]).name if len(positional) > 1 else "sample.bin"

        simulated_stdout = (
            "[SIMULATED OUTPUT - NOT EXECUTED]\n"
            "yara-x 0.8.0 (Rust rule engine)\n"
            f"INFO: Compiled ruleset {rules_name} (2 active rules)\n"
            f"SUSP_ELF_Packed [tags: packed, compressed] {target_name}\n"
            "0x120: $magic_bytes: 7f 45 4c 46\n"
            "0x340: $susp_str: \"UPX!\"\n"
            f"SUSP_Embedded_IP [tags: network, telemetry] {target_name}\n"
            "0x480: $ip_marker: \"192.0.2.100\"\n"
            f"Scan completed: 2 matches found in {target_name} (0.34 ms)\n"
        )

        return ToolExecutionResult(
            tool_id=self.tool_id,
            command=argv,
            exit_code=0,
            stdout=simulated_stdout,
            stderr="",
            simulated=True,
            execution_time_ms=8.5,
            details={
                "tool": "yara_x",
                "rules": rules_name,
                "target": target_name,
                "matches": ["SUSP_ELF_Packed", "SUSP_Embedded_IP"],
            },
        )

    def check_installed(self) -> dict[str, Any]:
        """Read-only check for local YARA-X binary or python package."""
        bin_path = shutil.which("yr") or shutil.which("yara-x")
        py_pkg = False
        try:
            import yara_x  # type: ignore # noqa: F401
            py_pkg = True
        except ImportError:
            pass

        missing = []
        if not bin_path and not py_pkg:
            missing.append("Rust toolchain / yr CLI binary (cargo install yara-x-cli)")
            missing.append("yara-x Python package (pip install yara-x)")

        return {
            "tool_id": self.tool_id,
            "installed": bool(bin_path or py_pkg),
            "binary_path": bin_path,
            "python_package_available": py_pkg,
            "version": None,
            "missing_dependencies": missing,
            "readiness": "SIMULATION_READY",
        }

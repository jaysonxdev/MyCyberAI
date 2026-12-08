"""Ghidra SRE Headless Decompiler & Analyzer Adapter.

Simulation-only adapter for Ghidra software reverse engineering.
Validates headless batch analysis arguments, enforces fixture containment,
and outputs deterministic simulated decompilation ASTs without executing Java or Ghidra binaries.
"""
import os
from pathlib import Path
import shutil
import time
from typing import Any

from .base import AdapterMode, BaseToolAdapter, ToolExecutionResult

ALLOWED_GHIDRA_FLAGS = frozenset({
    "-import", "-readonly", "-deleteproject", "-noanalysis",
    "-postscript", "-scriptpath", "-overwrite",
})


class GhidraAdapter(BaseToolAdapter):
    """Adapter for NSA Ghidra software reverse engineering suite (analyzeHeadless)."""

    def __init__(self, mode: AdapterMode = AdapterMode.SIMULATION_ONLY):
        super().__init__(tool_id="ghidra", name="Ghidra", mode=mode)

    def validate_command(self, argv: list[str], fixture_files: list[str] | None = None) -> None:
        """Validates headless Ghidra command structure against strict allowlist."""
        if not argv:
            raise ValueError("Ghidra command cannot be empty")

        bin_name = Path(argv[0]).name.lower()
        if not (bin_name.startswith("analyzeheadless") or bin_name.startswith("ghidra")):
            raise ValueError(f"Invalid Ghidra binary name: {argv[0]}")

        # Enforce minimum headless arguments: analyzeHeadless <project_location> <project_name>
        if len(argv) < 3:
            raise ValueError("Ghidra analyzeHeadless requires project location and project name arguments")

        # Parse flags and arguments
        idx = 3
        imported_file = None
        while idx < len(argv):
            arg = argv[idx]
            arg_lower = arg.lower()

            if arg_lower == "-import":
                if idx + 1 >= len(argv):
                    raise ValueError("Ghidra -import requires a target file argument")
                imported_file = argv[idx + 1]
                idx += 2
                continue
            elif arg_lower in ("-postscript", "-scriptpath"):
                if idx + 1 >= len(argv):
                    raise ValueError(f"Ghidra flag {arg} requires an argument")
                script_arg = argv[idx + 1]
                if ".." in script_arg or "/" in script_arg or "\\" in script_arg:
                    raise ValueError(f"Path traversal detected in Ghidra script parameter: {script_arg}")
                idx += 2
                continue
            elif arg_lower in ALLOWED_GHIDRA_FLAGS:
                idx += 1
                continue
            else:
                raise ValueError(f"Disallowed Ghidra flag or argument: '{arg}'")

        # Verify imported file matches fixture
        if imported_file:
            if ".." in imported_file or imported_file.startswith(("/", "\\")):
                raise ValueError(f"Path traversal detected in Ghidra import path: {imported_file}")
            if fixture_files is not None:
                base_name = Path(imported_file).name
                allowed_names = {Path(f).name for f in fixture_files}
                if base_name not in allowed_names and imported_file not in fixture_files:
                    raise ValueError(f"Imported file '{imported_file}' is not an approved fixture: {fixture_files}")

    def execute(self, argv: list[str], fixture_files: list[str] | None = None) -> ToolExecutionResult:
        """Produces deterministic simulated headless analysis without executing host binaries."""
        self.validate_command(argv, fixture_files)

        # Extract imported sample name if present
        sample_name = "sample.bin"
        for i, a in enumerate(argv):
            if a.lower() == "-import" and i + 1 < len(argv):
                sample_name = Path(argv[i + 1]).name
                break

        simulated_stdout = (
            "[SIMULATED OUTPUT - NOT EXECUTED]\n"
            "INFO  HEADLESS: Ghidra v11.0.3 (Build Public) - Analysis Engine Initialized\n"
            f"INFO  Importing file: {sample_name} (Format: Executable and Linking Format (ELF))\n"
            "INFO  Loading program: 64-bit Little Endian (x86_64, gcc)\n"
            "INFO  Auto-analysis started for 12 analyzer passes...\n"
            "INFO  Decompiler Parameter ID: Resolved 2 function prototypes.\n"
            "INFO  Disassembling function entry point: main @ 0x00101150\n"
            "--- [SIMULATED GHIDRA DECOMPILATION: main (0x00101150)] ---\n"
            "/* Decompiled by Ghidra Decompiler */\n"
            "int main(int argc, char **argv) {\n"
            "    int result;\n"
            "    result = compute_value(10, 5);\n"
            "    printf(\"[MyCyberAI Demo] Toy C calculation: %d\\n\", (ulong)(uint)result);\n"
            "    return 0;\n"
            "}\n"
            "--- [SIMULATED GHIDRA CALL GRAPH & XREFS] ---\n"
            "  main -> compute_value (call @ 0x00101158)\n"
            "  main -> printf (call @ 0x00101170, rodata string: 0x00102008)\n"
            "INFO  Auto-analysis complete. 2 functions identified, 1 string xref found.\n"
            "INFO  Headless batch processing finished successfully.\n"
        )

        return ToolExecutionResult(
            tool_id=self.tool_id,
            command=argv,
            exit_code=0,
            stdout=simulated_stdout,
            stderr="",
            simulated=True,
            execution_time_ms=18.5,
            details={
                "tool": "ghidra",
                "sample": sample_name,
                "functions_analyzed": 2,
                "decompiled": ["main", "compute_value"],
            },
        )

    def check_installed(self) -> dict[str, Any]:
        """Read-only check for local Ghidra installation and prerequisites."""
        ghidra_home = os.environ.get("GHIDRA_HOME")
        bin_path = shutil.which("analyzeHeadless") or shutil.which("ghidraRun")
        java_path = shutil.which("java")

        missing = []
        if not bin_path and not ghidra_home:
            missing.append("Ghidra release bundle (analyzeHeadless)")
        if not java_path:
            missing.append("Java 17+ JDK runtime")

        return {
            "tool_id": self.tool_id,
            "installed": bool(bin_path or ghidra_home),
            "binary_path": bin_path,
            "version": None,
            "ghidra_home": ghidra_home,
            "missing_dependencies": missing,
            "readiness": "SIMULATION_READY",
        }

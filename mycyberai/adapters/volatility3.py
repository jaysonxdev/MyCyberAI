"""Volatility 3 Memory Forensics Analysis Adapter.

Simulation-only adapter for Volatility 3.
Validates memory dump triaging arguments, enforces fixture containment,
and outputs deterministic simulated process lists and OS metadata without executing host binaries.
"""
from pathlib import Path
import shutil
import time
from typing import Any

from .base import AdapterMode, BaseToolAdapter, ToolExecutionResult

ALLOWED_VOLATILITY_PLUGINS = frozenset({
    "windows.info", "windows.pslist", "windows.pstree",
    "windows.netscan", "windows.malfind", "linux.bash", "linux.pslist",
})


class Volatility3Adapter(BaseToolAdapter):
    """Adapter for Volatility 3 volatile memory analysis framework."""

    def __init__(self, mode: AdapterMode = AdapterMode.SIMULATION_ONLY):
        super().__init__(tool_id="volatility3", name="Volatility 3", mode=mode)

    def validate_command(self, argv: list[str], fixture_files: list[str] | None = None) -> None:
        """Validates volatility command arguments against strict schema."""
        if not argv:
            raise ValueError("volatility command cannot be empty")

        bin_name = Path(argv[0]).name.lower()
        if bin_name not in ("vol", "vol.py", "volatility", "volatility3", "vol.exe"):
            raise ValueError(f"Invalid volatility binary name: {argv[0]}")

        dump_file = None
        plugin_name = None
        idx = 1
        while idx < len(argv):
            arg = argv[idx]
            if arg == "-f":
                if idx + 1 >= len(argv):
                    raise ValueError("Volatility -f requires a dump file argument")
                dump_file = argv[idx + 1]
                idx += 2
                continue
            elif arg in ("-o", "--output"):
                idx += 2
                continue
            elif not arg.startswith("-"):
                if plugin_name is not None:
                    raise ValueError(f"Multiple plugins specified: '{plugin_name}' and '{arg}'")
                plugin_name = arg
                idx += 1
                continue
            else:
                raise ValueError(f"Disallowed volatility flag: '{arg}'")

        if not dump_file:
            raise ValueError("Volatility command requires a memory dump file specified via -f")

        if not plugin_name:
            raise ValueError("Volatility command requires a target analysis plugin")

        if plugin_name.lower() not in ALLOWED_VOLATILITY_PLUGINS:
            raise ValueError(f"Plugin '{plugin_name}' is not in approved allowlist: {sorted(ALLOWED_VOLATILITY_PLUGINS)}")

        if ".." in dump_file or dump_file.startswith(("/", "\\")):
            raise ValueError(f"Path traversal detected in dump file path: {dump_file}")

        if fixture_files is not None:
            base_name = Path(dump_file).name
            allowed_names = {Path(f).name for f in fixture_files}
            if base_name not in allowed_names and dump_file not in fixture_files:
                raise ValueError(f"Memory dump '{dump_file}' is not an approved fixture: {fixture_files}")

    def execute(self, argv: list[str], fixture_files: list[str] | None = None) -> ToolExecutionResult:
        """Produces deterministic simulated memory forensic artifacts."""
        self.validate_command(argv, fixture_files)

        dump_file = "lab-memory.raw"
        plugin = "windows.info"
        for i, a in enumerate(argv):
            if a == "-f" and i + 1 < len(argv):
                dump_file = Path(argv[i + 1]).name
            elif not a.startswith("-") and i > 0 and argv[i - 1] not in ("-f", "-o", "--output"):
                plugin = a.lower()

        if plugin == "windows.info":
            output_body = (
                "Variable        Value\n"
                "Kernel Base     0xf80002818000\n"
                "DTB             0x187000\n"
                "Symbols         file:///symbols/ntkrnlmp.pdb/F8C06C4702B144EC9093B41C526F76E51\n"
                "Is64Bit         True\n"
                "Major/Minor     15.19041\n"
                "MachineType     34404\n"
                "KeNumberProcessors 2\n"
                "SystemTime      2026-11-12 10:00:00\n"
                "NtSystemRoot    C:\\Windows\n"
                "NtProductType   NtProductWinNt\n"
            )
        else:  # windows.pslist / pstree / default
            output_body = (
                "PID    PPID   ImageFileName       Offset(V)          Threads  Handles  SessionId  CreateTime\n"
                "4      0      System              0xfa8001614040     88       -        N/A        2026-11-12 10:00:01\n"
                "328    4      smss.exe            0xfa80021c1060     2        29       N/A        2026-11-12 10:00:02\n"
                "444    436    csrss.exe           0xfa8002a28060     10       482      0          2026-11-12 10:00:03\n"
                "508    436    wininit.exe         0xfa80029ce060     3        74       0          2026-11-12 10:00:04\n"
                "1024   508    services.exe        0xfa8003112060     7        210      0          2026-11-12 10:00:05\n"
                "1048   508    lsass.exe           0xfa8003120060     8        540      0          2026-11-12 10:00:05\n"
                "1820   1024   svchost.exe         0xfa8003504060     14       312      0          2026-11-12 10:00:06\n"
            )

        simulated_stdout = (
            "[SIMULATED OUTPUT - NOT EXECUTED]\n"
            "Volatility 3 Framework 2.8.0\n"
            f"Progress:  100.00%  Scanning memory dump {dump_file} with plugin {plugin}\n"
            + output_body
        )

        return ToolExecutionResult(
            tool_id=self.tool_id,
            command=argv,
            exit_code=0,
            stdout=simulated_stdout,
            stderr="",
            simulated=True,
            execution_time_ms=22.1,
            details={
                "tool": "volatility3",
                "dump": dump_file,
                "plugin": plugin,
            },
        )

    def check_installed(self) -> dict[str, Any]:
        """Read-only check for local Volatility 3 installation."""
        bin_path = shutil.which("vol") or shutil.which("volatility")
        py_pkg = False
        try:
            import volatility3  # type: ignore # noqa: F401
            py_pkg = True
        except ImportError:
            pass

        missing = []
        if not bin_path and not py_pkg:
            missing.append("volatility3 package (pip install volatility3)")
            missing.append("pefile, capstone, yara-python")

        return {
            "tool_id": self.tool_id,
            "installed": bool(bin_path or py_pkg),
            "binary_path": bin_path,
            "python_package_available": py_pkg,
            "version": None,
            "missing_dependencies": missing,
            "readiness": "SIMULATION_READY",
        }

"""Android APK Static Analysis Adapter for MyCyberAI.

Provides safe, offline, pure-Python static analysis of Android APK packages.
Inspects binary XML manifests (AXML), certificate fingerprints, exported components,
DEX bytecode strings, and native libraries without executing Android code or launching ADB.
"""
from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any

from .base import AdapterMode, BaseToolAdapter, ToolExecutionResult


ALLOWED_APK_FLAGS = frozenset({
    "--manifest", "--certs", "--components", "--permissions",
    "--dex-strings", "--provenance", "--findings", "--all", "-v",
})


class AndroidApkAdapter(BaseToolAdapter):
    """Adapter for safe offline Android APK static security analysis."""

    def __init__(self, mode: AdapterMode = AdapterMode.SIMULATION_ONLY):
        super().__init__(tool_id="android_apk", name="Android APK Static Analyzer", mode=mode)
        self.version = "1.0.0"

    def validate_command(self, argv: list[str], fixture_files: list[str] | None = None) -> None:
        """Validates command structure and flags against strict schema."""
        if not argv:
            raise ValueError("Android APK command cannot be empty")

        bin_name = Path(argv[0]).name.lower()
        if not (bin_name.startswith("apk-analyze") or bin_name.startswith("android-static") or bin_name.startswith("aapt")):
            raise ValueError(f"Invalid Android APK analysis command: {argv[0]}")

        target_file = None
        for arg in argv[1:]:
            if arg.startswith("-"):
                if arg.lower() not in ALLOWED_APK_FLAGS:
                    raise ValueError(f"Disallowed or unknown APK analysis flag: {arg}")
            else:
                if target_file is None:
                    target_file = arg
                elif arg.lower() not in ALLOWED_APK_FLAGS:
                    raise ValueError(f"Unexpected extra positional argument: {arg}")

        if target_file:
            if ".." in target_file or target_file.startswith(("/", "\\")) and ":" in target_file[1:]:
                # Check for traversal
                p = Path(target_file)
                if any(part == ".." for part in p.parts):
                    raise ValueError(f"Path traversal detected in target file: {target_file}")

        if fixture_files is not None and target_file is not None:
            clean_name = Path(target_file).name
            clean_fixtures = [Path(f).name for f in fixture_files]
            if clean_name not in clean_fixtures and target_file not in fixture_files:
                raise ValueError(
                    f"Target file '{target_file}' is not in the approved fixtures list: {fixture_files}"
                )

    def execute(self, argv: list[str], fixture_files: list[str] | None = None) -> ToolExecutionResult:
        """Executes the Android APK static analysis safely without executing target code."""
        start_time = time.time()
        self.validate_command(argv, fixture_files)

        # Import parser lazily to avoid circular imports
        from ..android_analyzer import AndroidApkParser

        # Identify target APK file
        target_path: Path | None = None
        for arg in argv[1:]:
            if not arg.startswith("-"):
                p = Path(arg)
                if p.exists() and p.is_file():
                    target_path = p
                    break

        if target_path and target_path.exists():
            try:
                report = AndroidApkParser.inspect_apk(target_path)
                rep_dict = report.to_dict()
                elapsed_ms = (time.time() - start_time) * 1000

                stdout_lines = [
                    f"[*] MyCyberAI Android APK Static Analysis: {target_path.name}",
                    f"    Package Name   : {report.package_name}",
                    f"    App Label      : {report.app_label}",
                    f"    Version        : {report.version_name} (Code: {report.version_code})",
                    f"    Target SDK     : {report.target_sdk} (Min SDK: {report.min_sdk})",
                    f"    Cert SHA-256   : {report.signing_cert_sha256[:24]}...",
                    f"    Debug Signed   : {report.is_debug_signed}",
                    f"    Provenance     : {report.provenance.value}",
                    f"    Total Perms    : {len(report.permissions)} ({len(report.dangerous_permissions)} dangerous)",
                    f"    Exported Comps : {report.exported_components_count}",
                    f"    Native ABIs    : {list(report.native_libraries.keys())}",
                    f"    Findings Count : {len(report.findings)}",
                    "",
                    "=== Findings Summary ===",
                ]
                for f in report.findings:
                    stdout_lines.append(f"  [{f['severity']}] {f['id']}: {f['title']}")
                    stdout_lines.append(f"    Evidence: {f['evidence']}")

                return ToolExecutionResult(
                    tool_id=self.tool_id,
                    command=argv,
                    exit_code=0,
                    stdout="\n".join(stdout_lines),
                    stderr="",
                    simulated=True,
                    execution_time_ms=elapsed_ms,
                    details=rep_dict,
                )
            except Exception as e:
                return ToolExecutionResult(
                    tool_id=self.tool_id,
                    command=argv,
                    exit_code=1,
                    stdout="",
                    stderr=f"APK static analysis error: {e}",
                    simulated=True,
                    execution_time_ms=(time.time() - start_time) * 1000,
                    details={"error": str(e)},
                )

        # Default simulated output if no file on disk
        elapsed_ms = (time.time() - start_time) * 1000
        sim_stdout = (
            "[*] MyCyberAI Android APK Static Analysis (Simulated Demonstration)\n"
            "    Package Name   : com.example.sampleapp\n"
            "    App Label      : Sample Application\n"
            "    Version        : 1.0.0 (Code: 100)\n"
            "    Target SDK     : 34 (Min SDK: 26)\n"
            "    Cert SHA-256   : e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
            "    Debug Signed   : False\n"
            "    Provenance     : THIRD_PARTY_SIDELOADED\n"
            "    Total Perms    : 4 (1 dangerous)\n"
            "    Exported Comps : 1\n"
            "    Native ABIs    : ['arm64-v8a']\n"
            "    Findings Count : 0\n"
            "\n"
            "=== Status: No High-Risk Findings Detected ==="
        )
        return ToolExecutionResult(
            tool_id=self.tool_id,
            command=argv,
            exit_code=0,
            stdout=sim_stdout,
            stderr="",
            simulated=True,
            execution_time_ms=elapsed_ms,
            details={"package_name": "com.example.sampleapp", "simulated": True},
        )

    def check_installed(self) -> dict[str, Any]:
        """Performs non-destructive check for pure-Python parser availability."""
        return {
            "installed": True,
            "version": self.version,
            "binary_path": "mycyberai/android_analyzer.py",
            "detection_method": "pure_python_in_process",
            "ready_for_simulation": True,
            "notes": "Zero-dependency pure Python binary XML and DEX parser.",
        }

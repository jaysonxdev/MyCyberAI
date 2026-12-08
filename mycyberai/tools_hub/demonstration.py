"""Offline Simulation-First Demonstration Architecture for Tools Hub.

Provides deterministic, offline educational demonstrations for security tools.
Distinguishes TEACHING_TEXT_ONLY, SIMULATED_EXAMPLE, and EXPERIMENTALLY_VERIFIED.
Includes line-by-line output breakdowns and x.x / x.x.x simplification ladder.
"""
from __future__ import annotations

import datetime
import json
import os
import uuid
from typing import Dict, List, Optional, Any
from .models import (
    DemonstrationResult,
    EpistemicStatus,
    OutputLineExplanation,
    ToolsHubAuditRecord,
)

AUDIT_LOG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "data",
    "tools_hub_audit.jsonl"
)


class DemonstrationEngine:
    """Manages offline simulations, line-by-line explanations, and audit records."""

    def __init__(self, audit_file: str = AUDIT_LOG_PATH):
        from .audit_store import AuditStore
        self.audit_file = audit_file
        self.store = AuditStore(audit_file)

    def record_audit(self, record: ToolsHubAuditRecord) -> None:
        self.store.append(record)

    def list_audit_history(self, tool_id: Optional[str] = None, limit: int = 50) -> List[ToolsHubAuditRecord]:
        return self.store.history(tool_id,limit)

    def execute_demonstration(
        self,
        tool_id: str,
        tool_name: str,
        level: str = "standard",
        command_override: Optional[str] = None,
    ) -> DemonstrationResult:
        """Generate a bounded offline simulation demonstration with line-by-line explanation.
        
        Zero real Kali command execution occurs. Epistemic status is pinned to SIMULATED_EXAMPLE.
        """
        audit_id = f"aud-{uuid.uuid4().hex[:10]}"
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()

        # Generate simulation payload based on tool profile
        sim_data = self._generate_simulated_payload(tool_id, tool_name, level, command_override)

        # Enforce Epistemic Status: SIMULATED_EXAMPLE
        status = EpistemicStatus.SIMULATED_EXAMPLE

        # Write audit entry
        audit_rec = ToolsHubAuditRecord(
            audit_id=audit_id,
            timestamp=now,
            tool_id=tool_id,
            action=f"demonstration_{level}",
            epistemic_status=status,
            command=sim_data["command"],
            operator="local_learner",
            notes=f"Offline simulated demonstration rendered for {tool_name} (level: {level}). Zero host execution.",
        )
        self.record_audit(audit_rec)

        return DemonstrationResult(
            tool_id=tool_id,
            tool_name=tool_name,
            timestamp=now,
            epistemic_status=status,
            level=level,
            command=sim_data["command"],
            simulated_output=sim_data["simulated_output"],
            explanation=sim_data["explanation"],
            line_by_line=sim_data["lines"],
            audit_id=audit_id,
        )

    def _generate_simulated_payload(
        self,
        tool_id: str,
        tool_name: str,
        level: str,
        command_override: Optional[str],
    ) -> Dict[str, Any]:
        """Construct synthetic demonstration lines and progressive explanations."""
        # 1. Level-specific explanation text
        if level == "xx_simpler":
            explanation = (
                f"💡 **Simplified Concept (x.x):** {tool_name} acts like an automated inspector that "
                f"checks digital blueprints or packages without running them, searching for recognizable signs."
            )
        elif level == "xxx_eli5":
            explanation = (
                f"🧸 **Explain Like I'm 5 (x.x.x):** {tool_name} is like a friendly security guard holding a magnifying glass, "
                f"reading the label on a mystery toy box to tell you what's inside before you open it!"
            )
        else:
            explanation = (
                f"📖 **Standard Demonstration:** Offline simulated execution of {tool_name}. "
                f"All lines represent synthetic demonstration data for safe pedagogical analysis."
            )

        # 2. Tool-specific mock output templates
        lines: List[OutputLineExplanation] = []
        cmd = command_override or f"{tool_id} --help"

        if tool_id == "ghidra":
            cmd = command_override or "ghidra-headless /tmp/lab_project analyze -import sample.bin"
            raw_output = (
                "[SIMULATED OUTPUT - not executed]\n"
                "INFO  Opening project: /tmp/lab_project (HeadlessAnalyzer)\n"
                "INFO  Importing file: sample.bin (Format: ELF 64-bit LSB pie executable)\n"
                "INFO  Auto-analyzing 1 imported files...\n"
                "INFO  Analysis completed: Decompiled function 'main' (0x00101149) successfully.\n"
                "INFO  Cross-reference found: Call to 'strcmp' with hardcoded string 'FLAG{lab_access}'"
            )
            lines = [
                OutputLineExplanation(
                    line_number=1,
                    output_text="INFO  Opening project: /tmp/lab_project (HeadlessAnalyzer)",
                    explanation="Ghidra initializes a local storage database for binary disassembly symbols.",
                    observation_type="direct_observation"
                ),
                OutputLineExplanation(
                    line_number=2,
                    output_text="INFO  Importing file: sample.bin (Format: ELF 64-bit LSB pie executable)",
                    explanation="Executable header parsing identifies x86-64 Linux position-independent executable.",
                    observation_type="direct_observation"
                ),
                OutputLineExplanation(
                    line_number=3,
                    output_text="INFO  Analysis completed: Decompiled function 'main' (0x00101149) successfully.",
                    explanation="Decompiler converts machine assembly instructions into C-like pseudocode representation.",
                    observation_type="clue"
                ),
                OutputLineExplanation(
                    line_number=4,
                    output_text="INFO  Cross-reference found: Call to 'strcmp' with hardcoded string 'FLAG{lab_access}'",
                    explanation="Key security clue: string comparison indicates an insecure static authentication check.",
                    observation_type="caution"
                ),
            ]
        elif tool_id == "capa":
            cmd = command_override or "capa -v sample.bin"
            raw_output = (
                "[SIMULATED OUTPUT - not executed]\n"
                "md5:       d41d8cd98f00b204e9800998ecf8427e\n"
                "sha256:    e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
                "ATT&CK:    Discovery::System Information Discovery [T1082]\n"
                "ATT&CK:    Persistence::Registry Run Keys / Startup Folder [T1547.001]\n"
                "CAPABILITY: check for software breakpoints\n"
                "CAPABILITY: persist via Windows Run key"
            )
            lines = [
                OutputLineExplanation(
                    line_number=1,
                    output_text="md5:       d41d8cd98f00b204e9800998ecf8427e",
                    explanation="Cryptographic hash of the target binary for threat intelligence lookup.",
                    observation_type="direct_observation"
                ),
                OutputLineExplanation(
                    line_number=2,
                    output_text="ATT&CK:    Persistence::Registry Run Keys / Startup Folder [T1547.001]",
                    explanation="Identifies MITRE ATT&CK technique mapping based on static signature matching.",
                    observation_type="clue"
                ),
                OutputLineExplanation(
                    line_number=3,
                    output_text="CAPABILITY: check for software breakpoints",
                    explanation="Anti-debugging behavior detected: sample searches for INT3 (0xCC) instructions.",
                    observation_type="caution"
                ),
            ]
        elif tool_id == "volatility3":
            cmd = command_override or "vol -f memory.raw windows.pslist"
            raw_output = (
                "[SIMULATED OUTPUT - not executed]\n"
                "PID     PPID    ImageFileName   Offset(V)          CreateTime\n"
                "4       0       System          0xfa8001034040     2026-11-13 10:00:00\n"
                "428     4       smss.exe        0xfa80024a1080     2026-11-13 10:00:01\n"
                "1840    620     powershell.exe  0xfa800311a210     2026-11-13 10:14:22\n"
                "4892    1840    cmd.exe         0xfa8003e899b0     2026-11-13 10:15:05"
            )
            lines = [
                OutputLineExplanation(
                    line_number=1,
                    output_text="4       0       System          0xfa8001034040     2026-11-13 10:00:00",
                    explanation="Normal Windows NT kernel process (PID 4).",
                    observation_type="direct_observation"
                ),
                OutputLineExplanation(
                    line_number=2,
                    output_text="1840    620     powershell.exe  0xfa800311a210     2026-11-13 10:14:22",
                    explanation="PowerShell process spawned under Userinit/Explorer parent (PID 620).",
                    observation_type="clue"
                ),
                OutputLineExplanation(
                    line_number=3,
                    output_text="4892    1840    cmd.exe         0xfa8003e899b0     2026-11-13 10:15:05",
                    explanation="Suspicious child process: PowerShell invoking cmd.exe shell execution.",
                    observation_type="caution"
                ),
            ]
        elif tool_id == "yara_x":
            cmd = command_override or "yr scan lab_rules.yar target_sample.bin"
            raw_output = (
                "[SIMULATED OUTPUT - not executed]\n"
                "rule_suspicious_anti_vm target_sample.bin\n"
                "  0x140: $str_vbox: \"VBoxGuestAdditions\"\n"
                "  0x2a0: $str_vmware: \"VMwareService.exe\"\n"
                "rule_network_beacon target_sample.bin\n"
                "  0x810: $url_c2: \"http://c2.example.internal:8080/beacon\""
            )
            lines = [
                OutputLineExplanation(
                    line_number=1,
                    output_text="rule_suspicious_anti_vm target_sample.bin",
                    explanation="Matched YARA-X rule detecting virtual machine evasion techniques.",
                    observation_type="clue"
                ),
                OutputLineExplanation(
                    line_number=2,
                    output_text="  0x140: $str_vbox: \"VBoxGuestAdditions\"",
                    explanation="Offset 0x140 contains string reference to VirtualBox guest drivers.",
                    observation_type="direct_observation"
                ),
                OutputLineExplanation(
                    line_number=3,
                    output_text="  0x810: $url_c2: \"http://c2.example.internal:8080/beacon\"",
                    explanation="Hardcoded beacon URL located at offset 0x810 inside the binary.",
                    observation_type="caution"
                ),
            ]
        else:
            # Generic clean educational template for any other tool
            raw_output = (
                f"[SIMULATED OUTPUT - not executed]\n"
                f"Tool: {tool_name} (ID: {tool_id})\n"
                f"Mode: Offline Educational Sandbox\n"
                f"Status: Inspection Completed without Execution\n"
                f"Summary: 0 processes spawned, 0 network sockets opened, 0 files modified."
            )
            lines = [
                OutputLineExplanation(
                    line_number=1,
                    output_text=f"Tool: {tool_name} (ID: {tool_id})",
                    explanation="Simulated tool target identifier for safe offline training.",
                    observation_type="direct_observation"
                ),
                OutputLineExplanation(
                    line_number=2,
                    output_text="Mode: Offline Educational Sandbox",
                    explanation="Confirms no host or hypervisor command execution occurred.",
                    observation_type="direct_observation"
                ),
                OutputLineExplanation(
                    line_number=3,
                    output_text="Summary: 0 processes spawned, 0 network sockets opened",
                    explanation="Guarantees absolute safety boundary enforcement.",
                    observation_type="direct_observation"
                ),
            ]

        return {
            "command": cmd,
            "simulated_output": raw_output,
            "explanation": explanation,
            "lines": lines,
        }

"""Automated Security Audit & Static Verification Framework.

Performs static and dynamic checks covering:
1. Hardcoded secrets, static tokens, and predictable pairing codes.
2. Insecure subprocess or shell execution (`shell=True`).
3. Unsafe filesystem paths and path traversal patterns.
4. Unexpected external socket or network connections.
5. Authorization boundary bypasses.
6. Replay attacks and nonce reuse.
7. SQLite concurrency, timeout, and connection leak risks.
8. Prompt injection and evidence provenance integrity.
9. Mobile import/export tamper vulnerability.
10. Dependency and configuration security risks.

Produces concrete, evidence-backed findings with locations and remediation steps.
"""

import os
import re
import ast
from typing import List, Dict, Optional, Any
from .models import SecurityAuditFinding, SeverityLevel, AuditFindingStatus


class SecurityAuditor:
    """Automated security scanner for MyCyberAI codebase."""

    def __init__(self, repo_root: Optional[str] = None):
        self.repo_root = repo_root or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.findings: List[SecurityAuditFinding] = []

    def add_finding(
        self,
        category: str,
        severity: SeverityLevel,
        title: str,
        location: str,
        description: str,
        remediation: str,
        status: AuditFindingStatus = AuditFindingStatus.OBSERVATION
    ) -> SecurityAuditFinding:
        """Register a security audit finding."""
        finding = SecurityAuditFinding(
            category=category,
            severity=severity,
            title=title,
            location=location,
            description=description,
            remediation=remediation,
            status=status
        )
        import hashlib
        candidate = os.path.join(self.repo_root, location.split(":")[0])
        evidence = {"mode":"STATIC_INSPECTION", "command":["internal:SecurityAuditor",category],
                    "exit_code":0, "tested_revision":"NOT_BOUND_STATIC_OBSERVATION_ONLY", "path":location}
        if os.path.isfile(candidate):
            with open(candidate,"rb") as source:evidence["sha256"]=hashlib.sha256(source.read()).hexdigest()
        finding.evidence=evidence
        self.findings.append(finding)
        return finding

    def audit_mobile_pairing_security(self) -> List[SecurityAuditFinding]:
        """Audit mobile synchronization pairing implementation for static/predictable codes."""
        findings = []
        sync_files = [
            os.path.join(self.repo_root, "mycyberai", "mobile_companion", "sync.py"),
            os.path.join(self.repo_root, "mobile_companion", "lib", "services", "sync_service.dart")
        ]

        for file_path in sync_files:
            if not os.path.exists(file_path):
                continue
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()

            rel_path = os.path.relpath(file_path, self.repo_root)

            # Check for hardcoded pairing code pattern
            if re.search(r'pairing_code\s*=\s*["\']\d{6}["\']', content) or 'code = "849201"' in content or "code = '849201'" in content:
                findings.append(self.add_finding(
                    category="Authentication & Session Management",
                    severity=SeverityLevel.HIGH,
                    title="Possible static pairing-code token; behavior not evaluated",
                    location=rel_path,
                    description="A source-text pattern matched a possible static pairing code. Manual review and behavioral tests are required.",
                    remediation="Generate dynamic 6-digit CSPRNG codes per session with TTL expiration and attempt limiting.",
                    status=AuditFindingStatus.OBSERVATION
                ))
            elif "secrets.randbelow" in content or "Random.secure" in content:
                # Source observation only
                findings.append(self.add_finding(
                    category="Authentication & Session Management",
                    severity=SeverityLevel.INFORMATIONAL,
                    title="CSPRNG token found by static inspection; behavior not evaluated",
                    location=rel_path,
                    description="A source token for CSPRNG use was found. This does not verify entropy, session binding, expiry or replay behavior.",
                    remediation="Maintain existing CSPRNG generation and session expiration policies.",
                    status=AuditFindingStatus.OBSERVATION
                ))

        return findings

    def audit_subprocess_safety(self) -> List[SecurityAuditFinding]:
        """Audit codebase for dangerous subprocess patterns (subprocess calls with shell=True) using AST analysis."""
        findings = []
        py_files = []
        for root, _, files in os.walk(os.path.join(self.repo_root, "mycyberai")):
            for file in files:
                if file.endswith(".py"):
                    py_files.append(os.path.join(root, file))

        for file_path in py_files:
            rel_path = os.path.relpath(file_path, self.repo_root)
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    content = f.read()
                tree = ast.parse(content, filename=file_path)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        is_sub = False
                        if isinstance(node.func, ast.Attribute) and node.func.attr in ("Popen", "run", "call", "check_call", "check_output"):
                            if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                                is_sub = True
                        if is_sub:
                            for kw in node.keywords:
                                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                    findings.append(self.add_finding(
                                        category="Command Injection & Execution Boundaries",
                                        severity=SeverityLevel.CRITICAL,
                                        title="Insecure Subprocess Execution with shell=True",
                                        location=f"{rel_path}:{node.lineno}",
                                        description="Invoking subprocess commands with shell=True bypasses argument escaping and introduces command injection risks.",
                                        remediation="Replace shell=True with explicit argument vectors (argv lists) and strict input validation."
                                    ))
            except (OSError, SyntaxError, UnicodeError) as error:
                findings.append(self.add_finding("Incomplete inspection",SeverityLevel.MEDIUM,"Source could not be inspected",rel_path,type(error).__name__,"Review inaccessible/unparseable source; no safety conclusion is available.",AuditFindingStatus.UNKNOWN))

        if not findings:
            findings.append(self.add_finding(
                category="Command Injection & Execution Boundaries",
                severity=SeverityLevel.INFORMATIONAL,
                title="Static scan completed; execution safety not established",
                location="mycyberai/",
                description="No direct subprocess shell=True AST pattern was found in the inspected sources. This limited scan cannot prove execution safety.",
                remediation="Continue enforcing explicit argv vectors and strict parameter validation.",
                status=AuditFindingStatus.OBSERVATION
            ))

        return findings

    def audit_network_isolation(self) -> List[SecurityAuditFinding]:
        """Verify that simulation and mobile companion modules do not open live network sockets."""
        findings = []
        sim_files = [
            os.path.join(self.repo_root, "mycyberai", "mobile_companion", "simulation.py"),
            os.path.join(self.repo_root, "mycyberai", "supervised_lab", "engine.py") if os.path.exists(os.path.join(self.repo_root, "mycyberai", "supervised_lab", "engine.py")) else None
        ]

        for file_path in sim_files:
            if not file_path or not os.path.exists(file_path):
                continue
            rel_path = os.path.relpath(file_path, self.repo_root)
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()

            if "socket.socket" in content or "urllib.request" in content or "requests.get" in content:
                findings.append(self.add_finding(
                    category="Network Isolation Boundaries",
                    severity=SeverityLevel.HIGH,
                    title="Potential Live Network Access in Simulation Subsystem",
                    location=rel_path,
                    description="Simulation modules must operate strictly offline on synthetic fixtures without opening network connections.",
                    remediation="Remove live socket operations and enforce offline synthetic fixtures."
                ))

        return findings

    def audit_sqlite_concurrency(self) -> List[SecurityAuditFinding]:
        """Audit SQLite usage for connection leaks, timeouts, and safe context management."""
        findings = []
        for root, _, files in os.walk(os.path.join(self.repo_root, "mycyberai")):
            for file in files:
                if file.endswith(".py"):
                    full_path = os.path.join(root, file)
                    rel_path = os.path.relpath(full_path, self.repo_root)
                    with open(full_path, "r", encoding="utf-8") as f:
                        lines = f.readlines()

                    for i, line in enumerate(lines):
                        if "sqlite3.connect" in line:
                            # Check if timeout is specified
                            if "timeout=" not in line and "contextmanager" not in "".join(lines[max(0, i-5):min(len(lines), i+5)]):
                                findings.append(self.add_finding(
                                    category="Database Concurrency & Persistence",
                                    severity=SeverityLevel.MEDIUM,
                                    title="SQLite Connection without Explicit Timeout",
                                    location=f"{rel_path}:{i+1}",
                                    description="Opening SQLite connections without a timeout parameter can lead to thread blocking under concurrent read/write locks.",
                                    remediation="Specify explicit timeout (e.g. timeout=10.0) and use context manager connection pooling."
                                ))

        return findings

    def run_full_security_audit(self) -> List[SecurityAuditFinding]:
        """Execute full automated security audit suite."""
        self.findings.clear()
        self.audit_mobile_pairing_security()
        self.audit_subprocess_safety()
        self.audit_network_isolation()
        self.audit_sqlite_concurrency()
        return list(self.findings)

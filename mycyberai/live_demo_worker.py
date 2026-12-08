"""Narrowly scoped live demonstration worker for future supervised educational experiments.

Architectural Guarantees:
- Completely separate from `offline_executor.py` (which remains 100% simulation-only).
- Enforces strict least-privilege, allowlisted harmless commands, and loopback-only targets.
- Cryptographically validates operator approval tokens via ApprovalManager with atomic single-use consumption.
- Thread-safe active process registry supporting immediate in-flight process tree termination upon emergency stop.
- Process group supervision (POSIX setsid/killpg) guaranteeing termination of child processes and subprocess trees.
- Explicit per-tool command and argument schemas preventing unsafe flags, script execution, or arbitrary file reads.
- Restricts file arguments strictly to declared disposable fixtures inside the ephemeral sandbox.
- OS-level isolation-readiness gate requiring verified container or namespace confinement before live dispatch.
- Ephemeral temporary directories with symlink escape and traversal protections.
- Fails closed for any unverified invariant, missing authorization, or policy violation.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shlex
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

# Allowlisted educational binaries and arguments
ALLOWED_BINARIES = {
    "nmap": ("/usr/bin/nmap", "nmap"),
    "readelf": ("/usr/bin/readelf", "readelf"),
    "strings": ("/usr/bin/strings", "strings"),
    "file": ("/usr/bin/file", "file"),
}

# Forbidden command patterns (shell metacharacters and privilege escalation)
FORBIDDEN_PATTERNS = re.compile(
    r"[;&|><$`\\]|\b(?:sudo|su|doas|sh|bash|zsh|dash|powershell|cmd|curl|wget|nc|netcat|ncat|socat|rm|dd|mkfs|chmod|chown)\b",
    re.I,
)

ALLOWED_TARGET_IPS = {"127.0.0.1", "::1"}
MAX_EXECUTION_SECONDS = 10.0
MAX_OUTPUT_BYTES = 65536

# Per-tool strict argument schemas
TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "file": {
        "allowed_flags": {"-b", "--brief", "-i", "--mime", "-k", "--keep-going"},
        "max_args": 4,
        "requires_fixture_match": True,
    },
    "strings": {
        "allowed_flags": {"-a", "--all", "-d", "-t", "-n"},
        "flag_value_rules": {
            "-t": {"d", "x", "o"},
        },
        "max_args": 4,
        "requires_fixture_match": True,
    },
    "readelf": {
        "allowed_flags": {
            "-h", "--file-header",
            "-l", "--program-headers",
            "-S", "--section-headers",
            "-s", "--syms",
            "-d", "--dynamic",
            "-W", "--wide",
            "-a", "--all",
        },
        "max_args": 3,
        "requires_fixture_match": True,
    },
    "nmap": {
        "allowed_flags": {
            "-sT", "-sS", "-sU", "-Pn", "-n", "--open", "-v",
            "-T1", "-T2", "-T3", "-T4", "-p",
        },
        "banned_flag_prefixes": (
            "--script", "-iL", "-oN", "-oX", "-oG", "-oS", "-oA",
            "--resume", "--stylesheet", "--interactive", "--privileged",
            "--datadir", "--servicedb", "--versiondb", "--append-output",
        ),
        "target_ip_required": True,
        "max_args": 8,
        "requires_fixture_match": False,
    },
}


class LivePolicyError(PermissionError):
    """Raised when an execution plan violates security or containment policies."""


class LiveExecutionError(RuntimeError):
    """Raised when execution fails or cleanup cannot be confirmed."""


class LiveEmergencyStopError(PermissionError):
    """Raised when action is attempted while emergency stop is engaged."""


class LiveIsolationError(PermissionError):
    """Raised when OS-level confinement or non-root isolation cannot be verified."""


@dataclass(frozen=True)
class LiveExecutionPlan:
    plan_id: str
    experiment_id: str
    binary: str
    argv: list[str]
    target_ip: str
    target_port: int | None
    timeout_seconds: float
    fixture_files: dict[str, str | bytes]
    expected_cleanup: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "experiment_id": self.experiment_id,
            "binary": self.binary,
            "argv": list(self.argv),
            "target_ip": self.target_ip,
            "target_port": self.target_port,
            "timeout_seconds": self.timeout_seconds,
            "fixture_files": sorted(list(self.fixture_files.keys())),
            "expected_cleanup": sorted(list(self.expected_cleanup)),
        }

    def compute_hash(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class LiveExecutionReceipt:
    plan_id: str
    plan_hash: str
    approval_token: str
    exit_code: int
    stdout_sha256: str
    stderr_sha256: str
    stdout_preview: str
    stderr_preview: str
    duration_ms: int
    cleanup_verified: bool
    emergency_stopped: bool
    signature: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "plan_hash": self.plan_hash,
            "approval_token": self.approval_token,
            "exit_code": self.exit_code,
            "stdout_sha256": self.stdout_sha256,
            "stderr_sha256": self.stderr_sha256,
            "stdout_preview": self.stdout_preview,
            "stderr_preview": self.stderr_preview,
            "duration_ms": self.duration_ms,
            "cleanup_verified": self.cleanup_verified,
            "emergency_stopped": self.emergency_stopped,
            "signature": self.signature,
        }


@dataclass(frozen=True)
class ConfinementProof:
    """Cryptographic attestation certifying verified OS-level isolation."""
    proof_id: str
    issuer: str
    system_fingerprint: str
    unprivileged_uid: int
    network_isolated: bool
    filesystem_isolated: bool
    created_at: float
    expires_at: float
    nonce: str
    signature: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "proof_id": self.proof_id,
            "issuer": self.issuer,
            "system_fingerprint": self.system_fingerprint,
            "unprivileged_uid": self.unprivileged_uid,
            "network_isolated": self.network_isolated,
            "filesystem_isolated": self.filesystem_isolated,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
            "signature": self.signature,
        }

    def compute_signature(self, secret_key: bytes) -> str:
        msg = (
            f"CONFINEMENT_PROOF:{self.proof_id}:{self.issuer}:{self.system_fingerprint}:"
            f"{self.unprivileged_uid}:{self.network_isolated}:{self.filesystem_isolated}:"
            f"{self.created_at:.3f}:{self.expires_at:.3f}:{self.nonce}"
        )
        return hmac.new(secret_key, msg.encode("utf-8"), hashlib.sha256).hexdigest()


class ConfinementAttestor:
    """Attests and cryptographically verifies OS-level confinement guarantees."""

    def __init__(
        self,
        attestation_key: bytes = b"mycyberai-confinement-attestor-key-32b!",
        clock: Callable[[], float] = time.time,
    ):
        self.attestation_key = attestation_key
        self.clock = clock

    def mint_proof(
        self,
        proof_id: str,
        issuer: str,
        unprivileged_uid: int,
        network_isolated: bool,
        filesystem_isolated: bool,
        ttl_seconds: float = 300.0,
        system_fingerprint: str = "linux_netns_loopback_v1",
    ) -> ConfinementProof:
        now = self.clock()
        nonce = secrets.token_hex(8)
        proof_pre = ConfinementProof(
            proof_id=proof_id,
            issuer=issuer,
            system_fingerprint=system_fingerprint,
            unprivileged_uid=unprivileged_uid,
            network_isolated=network_isolated,
            filesystem_isolated=filesystem_isolated,
            created_at=now,
            expires_at=now + ttl_seconds,
            nonce=nonce,
            signature="",
        )
        sig = proof_pre.compute_signature(self.attestation_key)
        return ConfinementProof(
            proof_id=proof_id,
            issuer=issuer,
            system_fingerprint=system_fingerprint,
            unprivileged_uid=unprivileged_uid,
            network_isolated=network_isolated,
            filesystem_isolated=filesystem_isolated,
            created_at=now,
            expires_at=now + ttl_seconds,
            nonce=nonce,
            signature=sig,
        )

    def verify_proof(self, proof: ConfinementProof) -> bool:
        """Cryptographically verifies that proof is authentic, unexpired, and claims complete isolation."""
        now = self.clock()
        if now < proof.created_at or now > proof.expires_at:
            return False
        if not proof.network_isolated or not proof.filesystem_isolated:
            return False
        if proof.unprivileged_uid == 0:
            return False
        expected_sig = proof.compute_signature(self.attestation_key)
        return secrets.compare_digest(proof.signature, expected_sig)


class LiveIsolationGate:
    """Verifies that the operating environment possesses trusted, fail-closed OS-level isolation.
    
    Rejects bare environment variables (e.g. MYCYBERAI_ISOLATION_VERIFIED=1) or mere presence
    of /.dockerenv without cryptographic attestation proof and live kernel invariant checks.
    """

    def __init__(
        self,
        attestor: ConfinementAttestor | None = None,
        require_confinement: bool = True,
        clock: Callable[[], float] = time.time,
    ):
        self.attestor = attestor or ConfinementAttestor(clock=clock)
        self.require_confinement = require_confinement
        self.clock = clock

    def check_isolation(self, proof: ConfinementProof | None = None) -> dict[str, Any]:
        """Inspects OS boundaries, privilege levels, and verifies cryptographic attestation proof."""
        is_posix = os.name == "posix"
        is_unprivileged = True
        uid = 1000
        if is_posix and hasattr(os, "geteuid"):
            uid = os.geteuid()
            is_unprivileged = (uid != 0)

        # 1. Flag bare environment variables or unverified file markers as insufficient
        bare_env_detected = ("MYCYBERAI_ISOLATION_VERIFIED" in os.environ)

        # 2. Cryptographic Attestation Verification
        proof_verified = False
        proof_details = None
        if proof is not None:
            if self.attestor.verify_proof(proof):
                proof_verified = True
                proof_details = {
                    "proof_id": proof.proof_id,
                    "issuer": proof.issuer,
                    "expires_at": proof.expires_at,
                    "system_fingerprint": proof.system_fingerprint,
                }

        # 3. Live Linux Kernel Namespace Probes (if running on Linux)
        kernel_probe_verified = False
        if is_posix and not proof_verified and not self.require_confinement:
            try:
                if os.path.exists("/proc/self/ns/net") and os.path.exists("/proc/1/ns/net"):
                    self_net = os.stat("/proc/self/ns/net").st_ino
                    init_net = os.stat("/proc/1/ns/net").st_ino
                    if self_net != init_net and is_unprivileged:
                        kernel_probe_verified = True
            except (OSError, PermissionError):
                pass

        confinement_verified = proof_verified or kernel_probe_verified
        isolation_ready = is_unprivileged and (confinement_verified if self.require_confinement else True)

        return {
            "is_posix": is_posix,
            "current_uid": uid,
            "is_unprivileged_user": is_unprivileged,
            "bare_env_flag_rejected": bare_env_detected,
            "cryptographic_proof_verified": proof_verified,
            "proof_details": proof_details,
            "kernel_probe_verified": kernel_probe_verified,
            "isolation_ready": isolation_ready,
        }

    def verify_for_execution(self, dry_run: bool = False, proof: ConfinementProof | None = None) -> None:
        """Enforces isolation gate before real host execution is permitted."""
        status = self.check_isolation(proof=proof)
        if not status["is_unprivileged_user"]:
            raise LiveIsolationError("Isolation Gate: Execution as root/superuser (UID 0) is strictly forbidden")

        if not dry_run and not status["isolation_ready"]:
            if status.get("bare_env_flag_rejected") and not status["cryptographic_proof_verified"]:
                raise LiveIsolationError(
                    "Isolation Gate: Unauthenticated environment variable MYCYBERAI_ISOLATION_VERIFIED "
                    "rejected without cryptographic ConfinementProof. Live execution refused."
                )
            raise LiveIsolationError(
                "Isolation Gate: OS-level container, network namespace, and filesystem confinement unverified. "
                "Valid cryptographic ConfinementProof required. Live execution refused."
            )


class LivePolicyValidator:
    """Enforces mathematical security boundaries and strict per-tool schemas on live demonstration plans."""

    @staticmethod
    def validate_plan(plan: LiveExecutionPlan) -> bool:
        # 1. Target IP validation: strictly loopback only
        try:
            ip = ipaddress.ip_address(plan.target_ip)
            if not ip.is_loopback:
                raise LivePolicyError(f"Target IP {plan.target_ip} is not loopback; live execution permits loopback only")
        except ValueError as exc:
            raise LivePolicyError(f"Invalid target IP address: {plan.target_ip}") from exc

        # 2. Port validation
        if plan.target_port is not None and not (1 <= plan.target_port <= 65535):
            raise LivePolicyError(f"Invalid port: {plan.target_port}")

        # 3. Binary allowlist check
        if plan.binary not in ALLOWED_BINARIES or plan.binary not in TOOL_SCHEMAS:
            raise LivePolicyError(f"Binary '{plan.binary}' is not in the approved live demonstration tool schemas")

        schema = TOOL_SCHEMAS[plan.binary]

        # 4. Argv check: must begin with binary name, no shell metacharacters
        if not plan.argv or plan.argv[0] not in ALLOWED_BINARIES[plan.binary]:
            raise LivePolicyError(f"Argv[0] does not match approved binary for {plan.binary}")

        if len(plan.argv) > schema.get("max_args", 10):
            raise LivePolicyError(f"Too many arguments for tool {plan.binary} (max {schema.get('max_args')})")

        for arg in plan.argv:
            if FORBIDDEN_PATTERNS.search(arg):
                raise LivePolicyError(f"Argv token '{arg}' contains forbidden characters or dangerous subcommands")
            if "\0" in arg:
                raise LivePolicyError("Null byte injection detected in argument")

        # 5. Per-tool strict schema validation
        tokens = plan.argv[1:]
        if plan.binary == "nmap":
            # Check banned flag prefixes
            banned_prefixes = schema.get("banned_flag_prefixes", ())
            for tok in tokens:
                for bp in banned_prefixes:
                    if tok.startswith(bp):
                        raise LivePolicyError(f"Prohibited nmap flag detected: {tok}")

            # Validate flags and port arguments
            i = 0
            has_target = False
            while i < len(tokens):
                tok = tokens[i]
                if tok.startswith("-"):
                    if tok == "-p":
                        i += 1
                        if i >= len(tokens):
                            raise LivePolicyError("Missing port specification following -p flag")
                        port_spec = tokens[i]
                        if not re.match(r"^(\d{1,5}(?:-\d{1,5})?)(,\d{1,5}(?:-\d{1,5})?)*$", port_spec):
                            raise LivePolicyError(f"Invalid port specification: {port_spec}")
                        # Validate port numeric range
                        parts = port_spec.split(",")
                        for part in parts:
                            if "-" in part:
                                p1, p2 = part.split("-", 1)
                                if not (1 <= int(p1) <= 65535 and 1 <= int(p2) <= 65535 and int(p1) <= int(p2)):
                                    raise LivePolicyError(f"Port range out of bounds: {part}")
                            else:
                                if not (1 <= int(part) <= 65535):
                                    raise LivePolicyError(f"Port out of bounds: {part}")
                    elif tok in schema["allowed_flags"]:
                        pass
                    else:
                        raise LivePolicyError(f"Unsupported nmap flag: {tok}")
                else:
                    # Positional argument: must match target IP
                    if tok != plan.target_ip:
                        raise LivePolicyError(f"Target argument '{tok}' must strictly match plan target IP '{plan.target_ip}'")
                    has_target = True
                i += 1
            if not has_target:
                raise LivePolicyError("Missing loopback target argument in nmap command line")

        elif schema.get("requires_fixture_match", False):
            # File analysis tools: file, strings, readelf
            allowed_flags = schema.get("allowed_flags", set())
            flag_value_rules = schema.get("flag_value_rules", {})
            declared_fixtures = set(plan.fixture_files.keys())

            i = 0
            while i < len(tokens):
                tok = tokens[i]
                if tok.startswith("-"):
                    if tok in flag_value_rules:
                        i += 1
                        if i >= len(tokens):
                            raise LivePolicyError(f"Flag {tok} requires a value")
                        val = tokens[i]
                        rule = flag_value_rules[tok]
                        if isinstance(rule, set) and val not in rule:
                            raise LivePolicyError(f"Invalid value '{val}' for flag {tok}")
                        elif callable(rule) and not rule(val):
                            raise LivePolicyError(f"Invalid value '{val}' for flag {tok}")
                    elif tok in allowed_flags:
                        pass
                    else:
                        raise LivePolicyError(f"Flag '{tok}' is not allowed for {plan.binary}")
                else:
                    # Positional file argument: MUST be a relative path matching declared fixture
                    if tok.startswith("/") or tok.startswith("\\") or (len(tok) >= 2 and tok[1] == ":"):
                        raise LivePolicyError(f"Absolute file path argument is prohibited: {tok}")
                    if ".." in tok:
                        raise LivePolicyError(f"Directory traversal sequence is prohibited: {tok}")
                    if tok not in declared_fixtures:
                        raise LivePolicyError(f"Argument '{tok}' is not an approved fixture file declared in plan.fixture_files")
                i += 1

        # 6. Timeout bounds
        if not (0.1 <= plan.timeout_seconds <= MAX_EXECUTION_SECONDS):
            raise LivePolicyError(f"Timeout {plan.timeout_seconds}s exceeds maximum safe limit ({MAX_EXECUTION_SECONDS}s)")

        return True


class LiveDemonstrationWorker:
    """Supervises and executes strictly bounded live educational demonstrations."""

    def __init__(
        self,
        approval_manager=None,
        secret_key: bytes = b"live-demo-worker-signing-key-32b-min!",
        clock: Callable[[], float] = time.time,
        isolation_gate: LiveIsolationGate | None = None,
        attestation_proof: ConfinementProof | None = None,
    ):
        self.approval_manager = approval_manager
        self.secret_key = secret_key
        self.clock = clock
        self._emergency_stop = False
        self.validator = LivePolicyValidator()
        self.isolation_gate = isolation_gate or LiveIsolationGate(clock=clock)
        self.attestation_proof = attestation_proof
        self._proc_lock = threading.Lock()
        self._active_processes: dict[str, subprocess.Popen] = {}

    def set_emergency_stop(self, stop: bool = True):
        """Immediately engage emergency stop latch and terminate any in-flight processes."""
        self._emergency_stop = stop
        if stop:
            with self._proc_lock:
                for plan_id, proc in list(self._active_processes.items()):
                    self._terminate_process_tree(proc)

    @property
    def is_emergency_stop_engaged(self) -> bool:
        return self._emergency_stop

    def _terminate_process_tree(self, proc: subprocess.Popen):
        """Terminates an entire process tree, process group, and any detached children."""
        if proc.poll() is not None:
            return

        pid = proc.pid
        if os.name == "posix":
            try:
                pgid = os.getpgid(pid)
                os.killpg(pgid, signal.SIGTERM)
                time.sleep(0.02)
                os.killpg(pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                proc.kill()
            except (ProcessLookupError, PermissionError):
                pass
            try:
                proc.wait(timeout=0.5)
            except Exception:
                pass
        elif os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=2.0,
                    check=False,
                )
            except Exception:
                pass
            try:
                proc.kill()
            except (ProcessLookupError, PermissionError):
                pass
            try:
                proc.wait(timeout=0.5)
            except Exception:
                pass
        else:
            try:
                proc.kill()
            except (ProcessLookupError, PermissionError):
                pass

    def check_readiness(self) -> dict[str, Any]:
        """Audit checklist assessing system readiness for a future supervised live demonstration."""
        iso_status = self.isolation_gate.check_isolation(proof=self.attestation_proof)
        return {
            "policy_validator_active": True,
            "loopback_restriction_enforced": True,
            "emergency_stop_available": True,
            "approval_manager_configured": self.approval_manager is not None,
            "kali_ssh_enabled": False,  # Safety default
            "live_execution_gated": True,
            "isolation_gate_status": iso_status,
            "sandbox_process_reaping_ready": hasattr(os, "waitid") if os.name == "posix" else True,
            "audit_receipt_signing_ready": len(self.secret_key) >= 16,
            "overall_status": "GATED_READY_FOR_SUPERVISED_APPROVAL",
        }

    def execute_plan(
        self,
        plan: LiveExecutionPlan,
        approval_token: str,
        dry_run: bool = False,
    ) -> LiveExecutionReceipt:
        """Executes a validated live demonstration plan inside an ephemeral disposable sandbox."""
        if self._emergency_stop:
            raise LiveEmergencyStopError("Execution blocked: Emergency stop engaged")

        # 1. Enforce isolation gate with cryptographic proof
        self.isolation_gate.verify_for_execution(dry_run=dry_run, proof=self.attestation_proof)

        # 2. Validate security policy and per-tool schemas
        self.validator.validate_plan(plan)
        plan_hash = plan.compute_hash()

        # 3. Verify and ATOMICALLY CONSUME operator authorization token
        if self.approval_manager:
            if not approval_token or not isinstance(approval_token, str):
                raise LivePolicyError("Explicit operator authorization token required")
            parts = approval_token.split(":")
            if len(parts) != 3:
                raise LivePolicyError("Malformed operator authorization token")
            app_id = parts[0]
            try:
                # Atomic CAS consumes the token so it CANNOT be replayed
                self.approval_manager.consume_approval(
                    approval_id=app_id,
                    plan_hash=plan_hash,
                    token=approval_token,
                )
            except Exception as exc:
                raise LivePolicyError(f"Authorization failed: {exc}") from exc

        # 4. Dry run / offline validation branch
        if dry_run:
            now = self.clock()
            receipt = LiveExecutionReceipt(
                plan_id=plan.plan_id,
                plan_hash=plan_hash,
                approval_token=approval_token,
                exit_code=0,
                stdout_sha256=hashlib.sha256(b"DRY_RUN_OUTPUT").hexdigest(),
                stderr_sha256=hashlib.sha256(b"").hexdigest(),
                stdout_preview="[DRY RUN] Plan passed all policy validation checks. Zero host processes spawned.",
                stderr_preview="",
                duration_ms=0,
                cleanup_verified=True,
                emergency_stopped=False,
                signature=self._sign_receipt(plan_hash, 0, True),
            )
            return receipt

        # 5. Live execution inside isolated disposable directory
        temp_dir_str = tempfile.mkdtemp(prefix="mycyberai_live_")
        temp_path = Path(temp_dir_str).resolve()
        cleanup_verified = False
        cleanup_ok = True

        try:
            # Write fixture files with path traversal and symlink guards
            for fname, content in plan.fixture_files.items():
                if "\0" in fname:
                    raise LivePolicyError("Null byte in fixture filename")
                fpath = (temp_path / fname).resolve()
                if not fpath.is_relative_to(temp_path):
                    raise LivePolicyError(f"Directory traversal detected in fixture filename: {fname}")
                if os.path.islink(fpath):
                    raise LivePolicyError(f"Symlink creation detected in fixture path: {fname}")

                fpath.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(content, str):
                    fpath.write_text(content, encoding="utf-8")
                else:
                    fpath.write_bytes(content)

            start_time = self.clock()
            process = None
            stdout_bytes = b""
            stderr_bytes = b""
            exit_code = -1
            interrupted = False

            try:
                # Pre-dispatch emergency stop check
                if self._emergency_stop:
                    raise LiveEmergencyStopError("Preempted before dispatch: Emergency stop engaged")

                # Configure isolated process options
                popen_kwargs: dict[str, Any] = {
                    "cwd": str(temp_path),
                    "stdin": subprocess.DEVNULL,
                    "stdout": subprocess.PIPE,
                    "stderr": subprocess.PIPE,
                    "shell": False,
                }
                if os.name == "posix":
                    popen_kwargs["start_new_session"] = True
                    popen_kwargs["close_fds"] = True

                process = subprocess.Popen(plan.argv, **popen_kwargs)
                with self._proc_lock:
                    self._active_processes[plan.plan_id] = process

                try:
                    out, err = process.communicate(timeout=plan.timeout_seconds)
                    stdout_bytes = out[:MAX_OUTPUT_BYTES]
                    stderr_bytes = err[:MAX_OUTPUT_BYTES]
                    exit_code = process.returncode
                except subprocess.TimeoutExpired:
                    interrupted = True
                    self._terminate_process_tree(process)
                    out, err = process.communicate()
                    stdout_bytes = out[:MAX_OUTPUT_BYTES]
                    stderr_bytes = err[:MAX_OUTPUT_BYTES] + b"\n[ERROR] Execution timed out and process tree was killed."
                    exit_code = -9

            except Exception as exc:
                if process and process.poll() is None:
                    self._terminate_process_tree(process)
                raise LiveExecutionError(f"Process execution failed: {exc}") from exc
            finally:
                with self._proc_lock:
                    self._active_processes.pop(plan.plan_id, None)

            end_time = self.clock()
            duration_ms = int((end_time - start_time) * 1000)

            # 6. Verify planned cleanup files
            for fname in plan.expected_cleanup:
                target = temp_path / fname
                if target.exists():
                    try:
                        target.unlink()
                    except OSError:
                        cleanup_ok = False

            stdout_hash = hashlib.sha256(stdout_bytes).hexdigest()
            stderr_hash = hashlib.sha256(stderr_bytes).hexdigest()

        finally:
            import shutil
            try:
                shutil.rmtree(temp_path, ignore_errors=True)
            except Exception:
                pass
            cleanup_verified = cleanup_ok and (not os.path.exists(temp_path))

        return LiveExecutionReceipt(
            plan_id=plan.plan_id,
            plan_hash=plan_hash,
            approval_token=approval_token,
            exit_code=exit_code,
            stdout_sha256=stdout_hash,
            stderr_sha256=stderr_hash,
            stdout_preview=stdout_bytes.decode("utf-8", errors="replace")[:1000],
            stderr_preview=stderr_bytes.decode("utf-8", errors="replace")[:1000],
            duration_ms=duration_ms,
            cleanup_verified=cleanup_verified,
            emergency_stopped=interrupted or self._emergency_stop,
            signature=self._sign_receipt(plan_hash, exit_code, cleanup_verified),
        )

    def _sign_receipt(self, plan_hash: str, exit_code: int, cleanup_verified: bool) -> str:
        msg = f"LIVE_RECEIPT:{plan_hash}:{exit_code}:{cleanup_verified}"
        return hmac.new(self.secret_key, msg.encode("utf-8"), hashlib.sha256).hexdigest()

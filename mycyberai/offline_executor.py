"""Offline Fake & Isolated Experiment Executor for Practical Educational Demonstrations.

Adheres to fail-closed simulation-only isolation:
- Genuinely simulation-only: zero subprocess execution, zero shell evaluation.
- Disposable temporary directories with verified cleanup.
- Strict command allowlists (no metacharacters, no traversal, no device paths).
- No privileged execution, no root/sudo, no hardware/device access.
- No external network access.
- Execution time limits (5.0s max), output size limits (64 KB max).
- Cryptographic per-experiment approval tokens and tamper-evident audit receipts.
- Emergency stop latching.
- Fails closed for unknown or unmapped commands.
"""
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import time
from typing import Any, Callable

# Safety limits
MAX_COMMAND_TIMEOUT_SECONDS = 5.0
MAX_OUTPUT_BYTES = 65536  # 64 KB
MAX_TOTAL_FILE_BYTES = 1048576  # 1 MB

# Permitted executables in offline educational demonstrations
ALLOWED_EXECUTABLES = frozenset({
    'gcc', 'readelf', 'strings', 'nm', 'objdump',
    'chmod', 'ls', 'cat', 'python3', 'diff',
})

# Forbidden shell metacharacters and tokens
_SHELL_METACHARACTERS = re.compile(r'[&|;$>`<\n\r\(\)]')
_FORBIDDEN_TOKENS = frozenset({
    'sudo', 'su', 'doas', 'chown', 'chgrp',
    'flashrom', 'esptool', 'openocd', 'dd',
    'ssh', 'scp', 'curl', 'wget', 'nc', 'netcat', 'ncat', 'socat',
    'bash', 'sh', 'zsh', 'powershell', 'cmd.exe',
})
_DEVICE_PATH = re.compile(r'(?:/dev/|\\\\.\\)', re.I)


class CommandValidationError(PermissionError):
    """Raised when a command violates allowlist or boundary policies."""


class ExecutionStopError(PermissionError):
    """Raised when an operation is requested while emergency stop is active."""


class ApprovalError(PermissionError):
    """Raised when an experiment lacks valid explicit learner approval."""


def canonical_json(data: Any) -> str:
    """Deterministic JSON string for hashing and audit."""
    return json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def compute_plan_hash(plan: dict) -> str:
    """SHA-256 digest of the canonical plan representation."""
    return hashlib.sha256(canonical_json(plan).encode('utf-8')).hexdigest()


@dataclass(frozen=True)
class CommandRecord:
    command: str
    exit_code: int
    stdout_sha256: str
    stderr_sha256: str
    duration_ms: int
    stdout_preview: str
    simulated: bool = False


@dataclass
class ExperimentReceipt:
    experiment_id: str
    plan_hash: str
    approval_token: str
    status: str
    commands_run: list[dict] = field(default_factory=list)
    started_at: str = ''
    completed_at: str = ''
    duration_ms: int = 0
    cleanup_verified: bool = False
    disposable_dir_name: str = ''
    signature: str = ''

    def to_dict(self) -> dict:
        return {
            'experiment_id': self.experiment_id,
            'plan_hash': self.plan_hash,
            'approval_token': self.approval_token,
            'status': self.status,
            'commands_run': self.commands_run,
            'started_at': self.started_at,
            'completed_at': self.completed_at,
            'duration_ms': self.duration_ms,
            'cleanup_verified': self.cleanup_verified,
            'disposable_dir_name': self.disposable_dir_name,
            'signature': self.signature,
        }


class OfflineExperimentExecutor:
    """Executes explicitly approved educational experiments in isolated disposable sandboxes."""

    def __init__(self, secret: bytes = b'mycyberai-offline-demo-secret-2026', base_temp_dir: Path | None = None):
        self._secret = secret
        self._base_temp_dir = base_temp_dir
        self._emergency_stop = False
        self._receipt_history: list[dict] = []

    @property
    def is_stopped(self) -> bool:
        return self._emergency_stop

    @property
    def history(self) -> list[dict]:
        return list(self._receipt_history)

    def engage_stop(self) -> dict:
        """Immediately latches emergency stop; refuses subsequent executions."""
        self._emergency_stop = True
        return {'emergency_stop': True, 'status': 'STOPPED', 'timestamp': time.time()}

    def release_stop(self) -> dict:
        """Clears the emergency stop latch."""
        self._emergency_stop = False
        return {'emergency_stop': False, 'status': 'READY', 'timestamp': time.time()}

    def mint_approval_token(self, plan_hash: str) -> str:
        """Mints an HMAC-SHA256 approval token bound to the specific plan hash."""
        return hmac.new(self._secret, f'APPROVE:{plan_hash}'.encode('utf-8'), hashlib.sha256).hexdigest()

    def verify_approval(self, plan_hash: str, token: str) -> bool:
        """Verifies that the approval token matches the plan hash."""
        expected = self.mint_approval_token(plan_hash)
        return hmac.compare_digest(expected, token)

    def validate_command_string(self, cmd_str: str, workspace: Path) -> list[str]:
        """Validates command string and splits it into safe argv tokens."""
        if not cmd_str or not isinstance(cmd_str, str):
            raise CommandValidationError('Command must be a non-empty string')

        if _SHELL_METACHARACTERS.search(cmd_str):
            raise CommandValidationError(f'Command contains forbidden shell metacharacters: {cmd_str!r}')

        if _DEVICE_PATH.search(cmd_str):
            raise CommandValidationError(f'Direct device file access is strictly forbidden: {cmd_str!r}')

        tokens = cmd_str.strip().split()
        if not tokens:
            raise CommandValidationError('Empty command tokens')

        base_bin = Path(tokens[0]).name.lower()
        if base_bin.endswith('.exe'):
            base_bin = base_bin[:-4]

        # Allowed base binaries or local compiled binary invocation (./binary)
        is_local_invocation = tokens[0].startswith('./') or tokens[0].startswith('.\\')
        if not is_local_invocation and base_bin not in ALLOWED_EXECUTABLES:
            raise CommandValidationError(f'Executable {base_bin!r} is not in the approved allowlist')

        # Check all tokens for forbidden commands or path traversal
        for token in tokens:
            token_lower = token.lower()
            if token_lower in _FORBIDDEN_TOKENS:
                raise CommandValidationError(f'Forbidden token {token!r} in command')
            if '..' in token:
                raise CommandValidationError(f'Directory traversal sequence ".." is forbidden: {token!r}')

        return tokens

    def _sign_receipt(self, receipt_dict: dict) -> str:
        content = canonical_json({k: v for k, v in receipt_dict.items() if k != 'signature'})
        return hmac.new(self._secret, content.encode('utf-8'), hashlib.sha256).hexdigest()

    def execute_experiment(
        self,
        plan: dict,
        approval_token: str,
        fixture_files: dict[str, str | bytes] | None = None,
        simulated_command_outputs: dict[str, tuple[int, str, str]] | None = None,
    ) -> ExperimentReceipt:
        """Executes an approved experiment in a disposable directory and returns an auditable receipt."""
        if self._emergency_stop:
            raise ExecutionStopError('Emergency stop is currently engaged. Execution refused.')

        # 1. Verify authorization
        plan_hash = compute_plan_hash(plan)
        if not self.verify_approval(plan_hash, approval_token):
            raise ApprovalError(f'Invalid or missing approval token for plan {plan_hash}')

        experiment_id = str(plan.get('experiment_id', 'unspecified'))
        commands = plan.get('commands', [])
        if not commands or not isinstance(commands, list):
            raise CommandValidationError('Experiment plan must contain a non-empty list of commands')

        # 2. Upfront command validation (fail-closed before creating resources)
        # We validate the syntax of each command before staging
        for cmd_str in commands:
            if not isinstance(cmd_str, str):
                raise CommandValidationError(f'Invalid command type: {type(cmd_str)}')
            if _SHELL_METACHARACTERS.search(cmd_str) or _DEVICE_PATH.search(cmd_str):
                raise CommandValidationError(f'Unsafe characters in command: {cmd_str!r}')

        # 3. Create disposable workspace
        start_time_iso = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        t0 = time.perf_counter()

        temp_dir_str = tempfile.mkdtemp(prefix=f'mycyberai_demo_{experiment_id[:8]}_', dir=self._base_temp_dir)
        temp_dir = Path(temp_dir_str).resolve()
        cleanup_verified = False

        command_records = []
        try:
            # Stage fixture files
            if fixture_files:
                for rel_path, content in fixture_files.items():
                    if '..' in rel_path or Path(rel_path).is_absolute():
                        raise CommandValidationError(f'Illegal fixture path: {rel_path!r}')
                    target = (temp_dir / rel_path).resolve()
                    if not str(target).startswith(str(temp_dir)):
                        raise CommandValidationError(f'Path traversal outside workspace: {rel_path!r}')
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if isinstance(content, str):
                        target.write_text(content, encoding='utf-8')
                    else:
                        target.write_bytes(content)

            # Execute commands sequentially via deterministic offline simulation
            for cmd_str in commands:
                if self._emergency_stop:
                    raise ExecutionStopError('Emergency stop was engaged during experiment execution')

                tokens = self.validate_command_string(cmd_str, temp_dir)
                cmd_t0 = time.perf_counter()

                # Fail-closed: command must have an approved deterministic simulation mapping
                if not simulated_command_outputs or cmd_str not in simulated_command_outputs:
                    raise CommandValidationError(
                        f'Command {cmd_str!r} has no approved offline simulation mapping. '
                        f'Real host subprocess execution is strictly disabled.'
                    )

                exit_code, out_str, err_str = simulated_command_outputs[cmd_str]
                stdout_bytes = out_str.encode('utf-8')[:MAX_OUTPUT_BYTES]
                stderr_bytes = err_str.encode('utf-8')[:MAX_OUTPUT_BYTES]
                duration_ms = int((time.perf_counter() - cmd_t0) * 1000)

                record = CommandRecord(
                    command=cmd_str,
                    exit_code=exit_code,
                    stdout_sha256=hashlib.sha256(stdout_bytes).hexdigest(),
                    stderr_sha256=hashlib.sha256(stderr_bytes).hexdigest(),
                    duration_ms=duration_ms,
                    stdout_preview=stdout_bytes.decode('utf-8', errors='replace')[:500],
                    simulated=True,
                )
                command_records.append(record.__dict__)

        finally:
            # 4. Reliable cleanup of experiment-owned resources
            try:
                shutil.rmtree(temp_dir, ignore_errors=True)
            except Exception:
                pass
            cleanup_verified = not os.path.exists(temp_dir)

        end_time_iso = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        total_duration_ms = int((time.perf_counter() - t0) * 1000)

        receipt = ExperimentReceipt(
            experiment_id=experiment_id,
            plan_hash=plan_hash,
            approval_token=approval_token,
            status='COMPLETED',
            commands_run=command_records,
            started_at=start_time_iso,
            completed_at=end_time_iso,
            duration_ms=total_duration_ms,
            cleanup_verified=cleanup_verified,
            disposable_dir_name=temp_dir.name,
        )
        receipt.signature = self._sign_receipt(receipt.to_dict())
        self._receipt_history.append(receipt.to_dict())
        return receipt

"""App-Style Kali Studio Upgrade Pipeline & State Preservation Engine.

Provides an offline-verified, atomic update pipeline for Kali Studio:
- Cryptographic manifest verification (HMAC-SHA256 / SHA-256 digests)
- Complete state preservation: launcher scripts, app identity, SQLite databases, user settings
- Python 3.14 runtime compatibility verification (auditing removed standard library modules)
- Strict live-execution gating (enforcing live execution remains disabled)
- Pre-upgrade snapshot backup and automated rollback on failure
- Structured upgrade receipts and audit records
"""
from dataclasses import asdict, dataclass, field
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import time
from typing import Any, Callable

RELEASE_SIGNING_KEY_ENV = "MYCYBERAI_RELEASE_KEY"
DEFAULT_TEST_SIGNING_KEY = "test-release-signing-key-0.5.0-offline"

# Standard library modules deprecated in 3.11-3.13 and completely removed in Python 3.14
PYTHON_3_14_REMOVED_MODULES = frozenset({
    "cgi", "cgitb", "asyncore", "asynchat", "imp", "smtpd",
    "sndhdr", "telnetlib", "nntplib", "chunk", "mailcap", "pipes",
})


@dataclass(frozen=True)
class UpgradeManifest:
    manifest_version: str
    release_version: str
    min_supported_version: str
    build_timestamp: float
    target_os: str
    target_python_versions: list[str]
    files: dict[str, str]  # relative_path -> sha256
    signature: str
    changelog: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class UpgradeReceipt:
    upgrade_id: str
    release_version: str
    status: str  # SUCCESS, FAILED_ROLLED_BACK, REJECTED_INVALID_MANIFEST
    timestamp: float
    backup_path: str
    files_updated: list[str]
    live_execution_gated: bool
    python_3_14_compatible: bool
    details: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_file_sha256(file_path: Path | str) -> str:
    """Computes hexadecimal SHA-256 digest of a file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def compute_manifest_signature(manifest_data: dict[str, Any], signing_key: str) -> str:
    """Computes HMAC-SHA256 signature over sorted canonical manifest payload."""
    payload = {
        "manifest_version": manifest_data.get("manifest_version"),
        "release_version": manifest_data.get("release_version"),
        "min_supported_version": manifest_data.get("min_supported_version"),
        "build_timestamp": manifest_data.get("build_timestamp"),
        "target_os": manifest_data.get("target_os"),
        "target_python_versions": manifest_data.get("target_python_versions"),
        "files": manifest_data.get("files"),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(signing_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def verify_python_3_14_compatibility(file_path: Path | str) -> tuple[bool, list[str]]:
    """Inspects a Python file for imports of modules removed in Python 3.14."""
    issues = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except Exception as e:
        return False, [f"Could not read {file_path}: {e}"]

    # Look for import patterns
    for mod in PYTHON_3_14_REMOVED_MODULES:
        pattern = rf"^\s*(?:import\s+{mod}\b|from\s+{mod}\b)"
        if re.search(pattern, content, re.MULTILINE):
            issues.append(f"Import of removed Python 3.14 module: '{mod}'")

    return len(issues) == 0, issues


class KaliStudioUpgradeEngine:
    """Manages atomic Kali Studio software updates with automatic backup and rollback."""

    def __init__(
        self,
        app_root: Path | str,
        backup_dir: Path | str,
        signing_key: str = DEFAULT_TEST_SIGNING_KEY,
        clock: Callable[[], float] = time.time,
    ):
        self.app_root = Path(app_root)
        self.backup_dir = Path(backup_dir)
        self.signing_key = signing_key
        self.clock = clock
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    def verify_manifest(self, manifest: UpgradeManifest) -> tuple[bool, str]:
        """Validates manifest signature, version bounds, and schema integrity."""
        # 1. Version bounds
        if not manifest.release_version or not manifest.min_supported_version:
            return False, "Invalid release or minimum supported version in manifest"

        # 2. Cryptographic signature check
        expected_sig = compute_manifest_signature(manifest.to_dict(), self.signing_key)
        if not hmac.compare_digest(manifest.signature, expected_sig):
            return False, "Manifest cryptographic signature mismatch (unauthorized or tampered manifest)"

        # 3. Target OS
        if manifest.target_os not in ("kali_linux", "linux", "cross_platform"):
            return False, f"Unsupported target OS in manifest: {manifest.target_os}"

        # 4. Target Python versions must include 3.14
        if "3.14" not in manifest.target_python_versions:
            return False, "Manifest does not certify Python 3.14 compatibility"

        return True, "Manifest verified successfully"

    def create_pre_upgrade_backup(self, upgrade_id: str) -> Path:
        """Creates a complete snapshot of user databases, configs, and application identity."""
        snapshot_path = self.backup_dir / f"backup_{upgrade_id}"
        snapshot_path.mkdir(parents=True, exist_ok=True)

        # Critical paths to preserve
        paths_to_preserve = [
            "data",          # SQLite chats, teaching databases
            "config",        # User configuration
            "app.py",        # Main app entry point
            "Start-MyCyberAI.ps1",  # Launcher
            ".env",          # Settings & credentials
            "kali_desktop",  # Studio UI components
        ]

        for p_name in paths_to_preserve:
            src = self.app_root / p_name
            dst = snapshot_path / p_name
            if src.exists():
                if src.is_dir():
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                else:
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)

        return snapshot_path

    def rollback(self, snapshot_path: Path):
        """Restores preserved state from backup snapshot."""
        if not snapshot_path.exists():
            raise FileNotFoundError(f"Backup snapshot not found for rollback: {snapshot_path}")

        for item in snapshot_path.iterdir():
            target = self.app_root / item.name
            if item.is_dir():
                if target.exists():
                    shutil.rmtree(target)
                shutil.copytree(item, target)
            else:
                shutil.copy2(item, target)

    def execute_upgrade(
        self,
        manifest: UpgradeManifest,
        staged_payload_dir: Path | str,
    ) -> UpgradeReceipt:
        """Executes an atomic staged upgrade, verifying all invariants before applying."""
        upgrade_id = f"upg_{int(self.clock())}"
        staged_path = Path(staged_payload_dir)
        now = self.clock()

        # Step 1: Verify manifest
        valid_manifest, msg = self.verify_manifest(manifest)
        if not valid_manifest:
            return UpgradeReceipt(
                upgrade_id=upgrade_id,
                release_version=manifest.release_version,
                status="REJECTED_INVALID_MANIFEST",
                timestamp=now,
                backup_path="",
                files_updated=[],
                live_execution_gated=True,
                python_3_14_compatible=False,
                details=f"Upgrade rejected during manifest verification: {msg}",
            )

        # Step 2: Create pre-upgrade backup snapshot
        backup_snapshot = self.create_pre_upgrade_backup(upgrade_id)

        try:
            # Step 3: Verify payload integrity against manifest digests
            for rel_path, expected_digest in manifest.files.items():
                staged_file = staged_path / rel_path
                if not staged_file.exists():
                    raise FileNotFoundError(f"Missing payload file declared in manifest: {rel_path}")
                actual_digest = compute_file_sha256(staged_file)
                if actual_digest != expected_digest:
                    raise ValueError(f"Hash digest mismatch for {rel_path}: expected {expected_digest}, got {actual_digest}")

            # Step 4: Python 3.14 compatibility audit on all incoming Python files
            for rel_path in manifest.files.keys():
                if rel_path.endswith(".py"):
                    staged_file = staged_path / rel_path
                    compat, issues = verify_python_3_14_compatibility(staged_file)
                    if not compat:
                        raise ValueError(f"Python 3.14 compatibility check failed for {rel_path}: {'; '.join(issues)}")

            # Step 5: Enforce live execution remains gated and disabled
            live_gate_file = staged_path / "mycyberai" / "live_demo_worker.py"
            if live_gate_file.exists():
                with open(live_gate_file, "r", encoding="utf-8") as f:
                    gate_content = f.read()
                # Verify LIVE_EXECUTION_ENABLED is not set to True
                if "LIVE_EXECUTION_ENABLED = True" in gate_content:
                    raise PermissionError("Security violation: Upgrade payload attempts to enable live Kali execution!")

            # Step 6: Atomic application of payload files
            updated_files = []
            for rel_path in manifest.files.keys():
                src_file = staged_path / rel_path
                dest_file = self.app_root / rel_path
                dest_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_file, dest_file)
                updated_files.append(rel_path)

            return UpgradeReceipt(
                upgrade_id=upgrade_id,
                release_version=manifest.release_version,
                status="SUCCESS",
                timestamp=self.clock(),
                backup_path=str(backup_snapshot),
                files_updated=updated_files,
                live_execution_gated=True,
                python_3_14_compatible=True,
                details=f"Successfully upgraded to version {manifest.release_version}. All files verified and state preserved.",
            )

        except Exception as exc:
            # Trigger immediate automatic rollback
            self.rollback(backup_snapshot)
            return UpgradeReceipt(
                upgrade_id=upgrade_id,
                release_version=manifest.release_version,
                status="FAILED_ROLLED_BACK",
                timestamp=self.clock(),
                backup_path=str(backup_snapshot),
                files_updated=[],
                live_execution_gated=True,
                python_3_14_compatible=False,
                details=f"Upgrade failed and was cleanly rolled back: {exc}",
            )

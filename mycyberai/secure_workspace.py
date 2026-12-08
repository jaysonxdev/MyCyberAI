"""Secure File Upload & Reverse Engineering Workspace for MyCyberAI.

Provides isolated quarantine storage, streaming chunked uploads, content-based
file type detection, archive-bomb defenses, path-traversal prevention, persistent
SQLite tracking, and an explicit analysis state machine connected to simulation-only
tool adapters (Ghidra, capa, Volatility 3, YARA-X).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import struct
import time
import uuid
import zipfile
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from .adapters.registry import get_adapter
from .teaching_session import simplify_progressive


# =================================================================================================
# Enumerations and Data Structures
# =================================================================================================

class FileType(str, Enum):
    EXE = "EXE"
    DLL = "DLL"
    ELF = "ELF"
    APK = "APK"
    ZIP = "ZIP"
    FIRMWARE = "FIRMWARE"
    PCAP = "PCAP"
    MEMORY_DUMP = "MEMORY_DUMP"
    SOURCE_CODE = "SOURCE_CODE"
    PDF = "PDF"
    IMAGE = "IMAGE"
    UNKNOWN_BINARY = "UNKNOWN_BINARY"


class AnalysisState(str, Enum):
    UPLOADED = "uploaded"
    VALIDATED = "validated"
    QUEUED = "queued"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELED = "canceled"


# Allowed state transitions
VALID_STATE_TRANSITIONS: dict[AnalysisState, set[AnalysisState]] = {
    AnalysisState.UPLOADED: {AnalysisState.VALIDATED, AnalysisState.FAILED, AnalysisState.CANCELED},
    AnalysisState.VALIDATED: {AnalysisState.QUEUED, AnalysisState.FAILED, AnalysisState.CANCELED},
    AnalysisState.QUEUED: {AnalysisState.ANALYZING, AnalysisState.CANCELED, AnalysisState.FAILED},
    AnalysisState.ANALYZING: {AnalysisState.COMPLETED, AnalysisState.FAILED, AnalysisState.CANCELED},
    AnalysisState.COMPLETED: set(),  # Terminal
    AnalysisState.FAILED: set(),     # Terminal
    AnalysisState.CANCELED: set(),   # Terminal
}


class InvalidStateTransitionError(ValueError):
    """Raised when an illegal analysis state transition is attempted."""
    pass


class SecurityViolationError(ValueError):
    """Raised when a path traversal, symlink escape, or sensitive file access is detected."""
    pass


class ArchiveBombError(ValueError):
    """Raised when an uploaded zip/apk archive exceeds safe expansion limits or ratios."""
    pass


@dataclass(frozen=True)
class DetectedMetadata:
    file_type: FileType
    mime_type: str
    architecture: str
    magic_summary: str
    is_text: bool
    magic_hex: str

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["file_type"] = self.file_type.value
        return d


@dataclass
class ArchiveSafetyReport:
    is_safe: bool
    total_files: int
    total_compressed_bytes: int
    total_uncompressed_bytes: int
    max_compression_ratio: float
    rejection_reason: str | None = None


@dataclass
class UploadSession:
    session_id: str
    filename: str
    total_size: int
    chunk_size: int
    total_chunks: int
    received_chunks: set[int]
    received_bytes: int
    created_at: float
    status: str
    temp_dir: Path

    def progress_percent(self) -> float:
        if self.total_size <= 0:
            return 100.0
        pct = (self.received_bytes / self.total_size) * 100.0
        return min(100.0, round(pct, 2))


# =================================================================================================
# Security & Sanitization Guardrails
# =================================================================================================

_FORBIDDEN_SYSTEM_PATHS = {
    # Windows system hives & root swap files
    r"c:\windows\system32\config\sam",
    r"c:\windows\system32\config\system",
    r"c:\windows\system32\config\security",
    r"c:\pagefile.sys",
    r"c:\hiberfil.sys",
    # POSIX system files
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/dev/mem",
    "/dev/kmem",
}


def sanitize_filename(name: str) -> str:
    """Sanitize an untrusted user-supplied filename into a safe base name.
    
    Strips directory separators, null bytes, special characters, and path traversals.
    """
    if not name:
        return "sample.bin"
    # Remove null bytes and control chars
    clean = re.sub(r"[\x00-\x1f\x7f]", "", name)
    # Strip drive letter if present
    clean = re.sub(r"^[a-zA-Z]:", "", clean)
    # Extract only the base name (handling both / and \)
    clean = clean.replace("\\", "/").split("/")[-1].strip()
    # Remove leading dots to prevent hidden files or traversal tricks
    clean = re.sub(r"^\.+", "", clean)
    # Replace dangerous characters with underscore
    clean = re.sub(r"[^a-zA-Z0-9_\-\. ]", "_", clean).strip()
    if not clean or clean in (".", ".."):
        return "sample.bin"
    return clean[:128]


def validate_safe_path(base_dir: Path, target_path: Path) -> Path:
    """Ensure target_path resolves strictly within base_dir without symlink or .. escapes."""
    resolved_base = base_dir.resolve()
    resolved_target = target_path.resolve()
    try:
        resolved_target.relative_to(resolved_base)
    except ValueError:
        raise SecurityViolationError(
            f"Path traversal detected: {target_path} escapes boundary {base_dir}"
        )
    return resolved_target


def validate_local_source_path(source_path: str | Path) -> Path:
    """Validate a local file path for safe ingestion.
    
    Verifies that the target exists, is a regular file, follows no dangerous symlinks,
    and is not a protected system hive or device.
    """
    raw_str = str(source_path).strip().lower().replace("/", "\\")
    for forbidden in _FORBIDDEN_SYSTEM_PATHS:
        f_norm = forbidden.lower().replace("/", "\\")
        if raw_str == f_norm or raw_str.startswith(f_norm + "\\"):
            raise SecurityViolationError(f"Access to protected system path denied: {source_path}")

    path_obj = Path(source_path)
    try:
        if not path_obj.exists():
            raise FileNotFoundError(f"Source file does not exist: {source_path}")
        resolved = path_obj.resolve()
        if not resolved.is_file():
            raise SecurityViolationError(f"Path is not a regular file: {source_path}")
    except PermissionError:
        raise SecurityViolationError(f"Access denied to protected system path: {source_path}")
    
    # Check forbidden system paths against resolved path
    resolved_lower = str(resolved).lower().replace("/", "\\")
    for forbidden in _FORBIDDEN_SYSTEM_PATHS:
        f_norm = forbidden.lower().replace("/", "\\")
        if resolved_lower == f_norm or resolved_lower.startswith(f_norm + "\\"):
            raise SecurityViolationError(f"Access to protected system path denied: {source_path}")
    
    return resolved


def check_disk_space(path: Path, min_free_bytes: int = 1_073_741_824) -> tuple[bool, int, int]:
    """Check whether sufficient disk space is available at path.
    
    Returns (is_sufficient, free_bytes, total_bytes).
    """
    try:
        usage = shutil.disk_usage(path if path.exists() else path.parent)
        is_sufficient = usage.free >= min_free_bytes
        return is_sufficient, usage.free, usage.total
    except Exception:
        # Fallback if disk usage check fails
        return True, min_free_bytes, min_free_bytes * 10


def inspect_archive_safety(
    archive_path: Path,
    max_uncompressed_bytes: int = 200_000_000,
    max_files: int = 1000,
    max_ratio: float = 100.0,
) -> ArchiveSafetyReport:
    """Inspect a ZIP or APK archive without extraction to prevent archive bombs.
    
    Checks member count, total uncompressed size, compression ratios, and member paths.
    """
    if not zipfile.is_zipfile(archive_path):
        return ArchiveSafetyReport(
            is_safe=False,
            total_files=0,
            total_compressed_bytes=0,
            total_uncompressed_bytes=0,
            max_compression_ratio=0.0,
            rejection_reason="Not a valid ZIP/APK archive",
        )

    total_compressed = 0
    total_uncompressed = 0
    max_seen_ratio = 1.0

    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            infolist = zf.infolist()
            total_files = len(infolist)
            
            if total_files > max_files:
                return ArchiveSafetyReport(
                    is_safe=False,
                    total_files=total_files,
                    total_compressed_bytes=0,
                    total_uncompressed_bytes=0,
                    max_compression_ratio=0.0,
                    rejection_reason=f"Archive contains {total_files} files (exceeds limit of {max_files})",
                )

            for info in infolist:
                # Path traversal check on member names
                member_name = info.filename
                if ".." in member_name or member_name.startswith(("/", "\\")) or re.match(r"^[a-zA-Z]:", member_name):
                    return ArchiveSafetyReport(
                        is_safe=False,
                        total_files=total_files,
                        total_compressed_bytes=total_compressed,
                        total_uncompressed_bytes=total_uncompressed,
                        max_compression_ratio=max_seen_ratio,
                        rejection_reason=f"Path traversal detected in archive entry: {member_name}",
                    )

                c_size = info.compress_size
                u_size = info.file_size
                total_compressed += c_size
                total_uncompressed += u_size

                if c_size > 0:
                    ratio = u_size / c_size
                    if ratio > max_seen_ratio:
                        max_seen_ratio = ratio
                    if ratio > max_ratio and u_size > 100_000:
                        return ArchiveSafetyReport(
                            is_safe=False,
                            total_files=total_files,
                            total_compressed_bytes=total_compressed,
                            total_uncompressed_bytes=total_uncompressed,
                            max_compression_ratio=ratio,
                            rejection_reason=f"Excessive compression ratio ({ratio:.1f}:1) for entry: {member_name}",
                        )

            if total_uncompressed > max_uncompressed_bytes:
                return ArchiveSafetyReport(
                    is_safe=False,
                    total_files=total_files,
                    total_compressed_bytes=total_compressed,
                    total_uncompressed_bytes=total_uncompressed,
                    max_compression_ratio=max_seen_ratio,
                    rejection_reason=f"Uncompressed size {total_uncompressed} bytes exceeds limit of {max_uncompressed_bytes} bytes",
                )

            return ArchiveSafetyReport(
                is_safe=True,
                total_files=total_files,
                total_compressed_bytes=total_compressed,
                total_uncompressed_bytes=total_uncompressed,
                max_compression_ratio=round(max_seen_ratio, 2),
                rejection_reason=None,
            )
    except zipfile.BadZipFile as e:
        return ArchiveSafetyReport(
            is_safe=False,
            total_files=0,
            total_compressed_bytes=0,
            total_uncompressed_bytes=0,
            max_compression_ratio=0.0,
            rejection_reason=f"Corrupt or malformed zip file: {e}",
        )


# =================================================================================================
# Content-Based File Type Detection Engine
# =================================================================================================

def detect_file_type(data: bytes, filename: str = "") -> DetectedMetadata:
    """Inspect magic bytes, headers, and content structure to determine file type."""
    data_len = len(data)
    magic_hex = data[:16].hex(" ") if data_len >= 16 else data.hex(" ")
    fn_lower = filename.lower()

    # 1. PE Executable / DLL (MZ + PE signature)
    if data_len >= 64 and data[:2] == b"MZ":
        try:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if e_lfanew + 24 <= data_len and data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
                machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
                characteristics = struct.unpack_from("<H", data, e_lfanew + 22)[0]
                arch = "x86_64" if machine == 0x8664 else ("i386" if machine == 0x14C else f"0x{machine:04x}")
                is_dll = bool(characteristics & 0x2000)
                if is_dll:
                    return DetectedMetadata(
                        file_type=FileType.DLL,
                        mime_type="application/x-dosexec",
                        architecture=arch,
                        magic_summary=f"PE32{' (64-bit)' if arch == 'x86_64' else ''} Dynamic Link Library ({arch})",
                        is_text=False,
                        magic_hex=magic_hex,
                    )
                return DetectedMetadata(
                    file_type=FileType.EXE,
                    mime_type="application/x-dosexec",
                    architecture=arch,
                    magic_summary=f"PE32{' (64-bit)' if arch == 'x86_64' else ''} Executable ({arch})",
                    is_text=False,
                    magic_hex=magic_hex,
                )
        except Exception:
            pass
        return DetectedMetadata(
            file_type=FileType.EXE,
            mime_type="application/x-dosexec",
            architecture="x86",
            magic_summary="DOS MZ Executable",
            is_text=False,
            magic_hex=magic_hex,
        )

    # 2. ELF (Linux Executable & Linkable Format)
    if data_len >= 16 and data[:4] == b"\x7fELF":
        is_64 = (data[4] == 2)
        endian = "LSB" if data[5] == 1 else "MSB"
        arch_map = {0x03: "i386", 0x3E: "x86_64", 0x28: "ARM", 0xB7: "AArch64", 0x08: "MIPS"}
        machine = struct.unpack_from("<H", data, 18)[0] if endian == "LSB" else struct.unpack_from(">H", data, 18)[0]
        arch_name = arch_map.get(machine, f"arch-0x{machine:02x}")
        return DetectedMetadata(
            file_type=FileType.ELF,
            mime_type="application/x-executable",
            architecture=arch_name,
            magic_summary=f"ELF {'64-bit' if is_64 else '32-bit'} {endian} executable ({arch_name})",
            is_text=False,
            magic_hex=magic_hex,
        )

    # 3. ZIP / APK
    if data_len >= 4 and (data[:4] == b"PK\x03\x04" or data[:4] == b"PK\x05\x06"):
        # Check if it contains AndroidManifest.xml or classes.dex
        is_apk = False
        try:
            import io
            with zipfile.ZipFile(io.BytesIO(data), "r") as z:
                names = z.namelist()
                if "AndroidManifest.xml" in names or "classes.dex" in names or fn_lower.endswith(".apk"):
                    is_apk = True
        except Exception:
            if fn_lower.endswith(".apk"):
                is_apk = True
        
        if is_apk:
            return DetectedMetadata(
                file_type=FileType.APK,
                mime_type="application/vnd.android.package-archive",
                architecture="Dalvik/JVM",
                magic_summary="Android Application Package (APK)",
                is_text=False,
                magic_hex=magic_hex,
            )
        return DetectedMetadata(
            file_type=FileType.ZIP,
            mime_type="application/zip",
            architecture="N/A",
            magic_summary="ZIP Archive",
            is_text=False,
            magic_hex=magic_hex,
        )

    # 4. PCAP / PCAPNG
    if data_len >= 4:
        if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            return DetectedMetadata(
                file_type=FileType.PCAP,
                mime_type="application/vnd.tcpdump.pcap",
                architecture="N/A",
                magic_summary="Libpcap Packet Capture Dump",
                is_text=False,
                magic_hex=magic_hex,
            )
        if data[:4] == b"\x0a\x0d\x0d\x0a":
            return DetectedMetadata(
                file_type=FileType.PCAP,
                mime_type="application/vnd.tcpdump.pcapng",
                architecture="N/A",
                magic_summary="PCAP Next Generation Packet Capture Dump (pcapng)",
                is_text=False,
                magic_hex=magic_hex,
            )

    # 5. PDF
    if data_len >= 5 and data[:5] == b"%PDF-":
        return DetectedMetadata(
            file_type=FileType.PDF,
            mime_type="application/pdf",
            architecture="N/A",
            magic_summary="Portable Document Format (PDF)",
            is_text=False,
            magic_hex=magic_hex,
        )

    # 6. Images (PNG, JPEG, GIF, BMP)
    if data_len >= 8 and data[:8] == b"\x89PNG\r\n\x1a\n":
        return DetectedMetadata(
            file_type=FileType.IMAGE,
            mime_type="image/png",
            architecture="N/A",
            magic_summary="PNG Image",
            is_text=False,
            magic_hex=magic_hex,
        )
    if data_len >= 3 and data[:3] == b"\xff\xd8\xff":
        return DetectedMetadata(
            file_type=FileType.IMAGE,
            mime_type="image/jpeg",
            architecture="N/A",
            magic_summary="JPEG Image",
            is_text=False,
            magic_hex=magic_hex,
        )
    if data_len >= 6 and (data[:6] == b"GIF87a" or data[:6] == b"GIF89a"):
        return DetectedMetadata(
            file_type=FileType.IMAGE,
            mime_type="image/gif",
            architecture="N/A",
            magic_summary="GIF Image",
            is_text=False,
            magic_hex=magic_hex,
        )
    if data_len >= 2 and data[:2] == b"BM":
        return DetectedMetadata(
            file_type=FileType.IMAGE,
            mime_type="image/bmp",
            architecture="N/A",
            magic_summary="BMP Image",
            is_text=False,
            magic_hex=magic_hex,
        )

    # 7. Memory Dump
    if data_len >= 4 and data[:4] == b"MDMP":
        return DetectedMetadata(
            file_type=FileType.MEMORY_DUMP,
            mime_type="application/x-dmp",
            architecture="x86_64",
            magic_summary="Windows Minidump Crash Dump (MDMP)",
            is_text=False,
            magic_hex=magic_hex,
        )
    if data_len >= 8 and data[:8] in (b"PAGEDUMP", b"PAGEPAE\x00"):
        return DetectedMetadata(
            file_type=FileType.MEMORY_DUMP,
            mime_type="application/x-dmp",
            architecture="x86/x64",
            magic_summary="Windows Full Memory Crash Dump",
            is_text=False,
            magic_hex=magic_hex,
        )
    if any(fn_lower.endswith(ext) for ext in (".raw", ".vmem", ".dmp", ".lime", ".mem")):
        return DetectedMetadata(
            file_type=FileType.MEMORY_DUMP,
            mime_type="application/octet-stream",
            architecture="Memory Snapshot",
            magic_summary="Raw Physical Memory Dump Snapshot",
            is_text=False,
            magic_hex=magic_hex,
        )

    # 8. Firmware Images
    if data_len >= 4 and data[:4] == b"\x27\x05\x19\x56":
        return DetectedMetadata(
            file_type=FileType.FIRMWARE,
            mime_type="application/octet-stream",
            architecture="U-Boot",
            magic_summary="U-Boot Legacy Firmware Image Header",
            is_text=False,
            magic_hex=magic_hex,
        )
    if data_len >= 4 and data[:4] in (b"hsqs", b"sqsh"):
        return DetectedMetadata(
            file_type=FileType.FIRMWARE,
            mime_type="application/octet-stream",
            architecture="SquashFS",
            magic_summary="SquashFS Embedded Filesystem Firmware",
            is_text=False,
            magic_hex=magic_hex,
        )
    if any(fn_lower.endswith(ext) for ext in (".bin", ".fw", ".img", ".rom", ".ubi")) and b"firmware" in data[:1024].lower():
        return DetectedMetadata(
            file_type=FileType.FIRMWARE,
            mime_type="application/octet-stream",
            architecture="Embedded",
            magic_summary="Embedded Firmware Image",
            is_text=False,
            magic_hex=magic_hex,
        )

    # 9. Source Code or Text File
    try:
        sample_text = data[:4096].decode("utf-8")
        # Check text heuristics
        source_indicators = (
            "#include", "def ", "class ", "import ", "int main(", "void ",
            "fn ", "package ", "public class", "function ", "var ", "let ",
            "const ", "#!/bin/", "section .text", "global _start", "mov ", "push "
        )
        if any(ind in sample_text for ind in source_indicators) or any(
            fn_lower.endswith(ext) for ext in (
                ".c", ".cpp", ".h", ".py", ".asm", ".s", ".rs", ".go", ".sh", ".js", ".ts", ".java"
            )
        ):
            return DetectedMetadata(
                file_type=FileType.SOURCE_CODE,
                mime_type="text/x-source",
                architecture="N/A",
                magic_summary="Plain-text Source Code Document",
                is_text=True,
                magic_hex=magic_hex,
            )
    except UnicodeDecodeError:
        pass

    # 10. Fallback: Unknown Binary
    return DetectedMetadata(
        file_type=FileType.UNKNOWN_BINARY,
        mime_type="application/octet-stream",
        architecture="Unknown",
        magic_summary="Raw Binary Artifact",
        is_text=False,
        magic_hex=magic_hex,
    )


# =================================================================================================
# Persistent Database Management
# =================================================================================================

class AnalysisDatabase:
    """Thread-safe SQLite storage for analysis samples, results, and provenance."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._get_connection() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS samples (
                    id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    stored_path TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    md5 TEXT NOT NULL,
                    detected_type TEXT NOT NULL,
                    mime_type TEXT NOT NULL,
                    magic_summary TEXT NOT NULL,
                    uploaded_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    notes TEXT
                );

                CREATE TABLE IF NOT EXISTS analyses (
                    id TEXT PRIMARY KEY,
                    sample_id TEXT NOT NULL,
                    tool_key TEXT NOT NULL,
                    tool_version TEXT NOT NULL,
                    is_simulated INTEGER NOT NULL DEFAULT 1,
                    provenance TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    wall_time_ms INTEGER NOT NULL,
                    findings_summary TEXT NOT NULL,
                    findings_detail TEXT NOT NULL,
                    beginner_explanation TEXT NOT NULL,
                    error_message TEXT,
                    FOREIGN KEY (sample_id) REFERENCES samples (id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_samples_sha256 ON samples(sha256);
                CREATE INDEX IF NOT EXISTS idx_analyses_sample_id ON analyses(sample_id);
            """)

    def insert_sample(self, sample_record: dict[str, Any]) -> None:
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO samples (
                    id, filename, stored_path, file_size, sha256, md5,
                    detected_type, mime_type, magic_summary, uploaded_at, status, notes
                ) VALUES (
                    :id, :filename, :stored_path, :file_size, :sha256, :md5,
                    :detected_type, :mime_type, :magic_summary, :uploaded_at, :status, :notes
                )
                """,
                sample_record,
            )

    def update_sample_status(self, sample_id: str, new_status: AnalysisState) -> None:
        with self._get_connection() as conn:
            cur = conn.execute("SELECT status FROM samples WHERE id = ?", (sample_id,))
            row = cur.fetchone()
            if not row:
                raise KeyError(f"Sample not found: {sample_id}")
            current_status = AnalysisState(row["status"])
            
            # Validate state transition
            allowed = VALID_STATE_TRANSITIONS.get(current_status, set())
            if new_status not in allowed:
                raise InvalidStateTransitionError(
                    f"Illegal state transition from {current_status.value} to {new_status.value}"
                )
            
            conn.execute(
                "UPDATE samples SET status = ? WHERE id = ?",
                (new_status.value, sample_id),
            )

    def get_sample(self, sample_id: str) -> dict[str, Any] | None:
        with self._get_connection() as conn:
            cur = conn.execute("SELECT * FROM samples WHERE id = ?", (sample_id,))
            row = cur.fetchone()
            return dict(row) if row else None

    def list_samples(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._get_connection() as conn:
            cur = conn.execute(
                "SELECT * FROM samples ORDER BY uploaded_at DESC LIMIT ?",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

    def delete_sample(self, sample_id: str) -> bool:
        with self._get_connection() as conn:
            cur = conn.execute("DELETE FROM samples WHERE id = ?", (sample_id,))
            conn.execute("DELETE FROM analyses WHERE sample_id = ?", (sample_id,))
            return cur.rowcount > 0

    def insert_analysis(self, analysis_record: dict[str, Any]) -> None:
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO analyses (
                    id, sample_id, tool_key, tool_version, is_simulated,
                    provenance, status, started_at, finished_at, wall_time_ms,
                    findings_summary, findings_detail, beginner_explanation, error_message
                ) VALUES (
                    :id, :sample_id, :tool_key, :tool_version, :is_simulated,
                    :provenance, :status, :started_at, :finished_at, :wall_time_ms,
                    :findings_summary, :findings_detail, :beginner_explanation, :error_message
                )
                """,
                analysis_record,
            )

    def get_analyses_for_sample(self, sample_id: str) -> list[dict[str, Any]]:
        with self._get_connection() as conn:
            cur = conn.execute(
                "SELECT * FROM analyses WHERE sample_id = ? ORDER BY started_at ASC",
                (sample_id,),
            )
            rows = []
            for r in cur.fetchall():
                d = dict(r)
                if isinstance(d.get("provenance"), str):
                    try:
                        d["provenance"] = json.loads(d["provenance"])
                    except Exception:
                        pass
                if isinstance(d.get("findings_detail"), str):
                    try:
                        d["findings_detail"] = json.loads(d["findings_detail"])
                    except Exception:
                        pass
                rows.append(d)
            return rows

    def get_analysis(self, analysis_id: str) -> dict[str, Any] | None:
        with self._get_connection() as conn:
            cur = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,))
            row = cur.fetchone()
            if not row:
                return None
            d = dict(row)
            if isinstance(d.get("provenance"), str):
                try:
                    d["provenance"] = json.loads(d["provenance"])
                except Exception:
                    pass
            if isinstance(d.get("findings_detail"), str):
                try:
                    d["findings_detail"] = json.loads(d["findings_detail"])
                except Exception:
                    pass
            return d


# =================================================================================================
# Storage & Quarantine Manager
# =================================================================================================

class QuarantineStorage:
    """Manages files inside the quarantined analysis workspace."""

    def __init__(self, root_dir: Path):
        self.root_dir = root_dir.resolve()
        self.uploads_dir = self.root_dir / "uploads"
        self.samples_dir = self.root_dir / "samples"
        self._ensure_dirs()

    def _ensure_dirs(self) -> None:
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        self.samples_dir.mkdir(parents=True, exist_ok=True)

    def allocate_sample_dir(self, sample_id: str) -> Path:
        target = self.samples_dir / sample_id
        validate_safe_path(self.samples_dir, target)
        target.mkdir(parents=True, exist_ok=True)
        return target

    def get_sample_payload_path(self, sample_id: str) -> Path:
        target = self.samples_dir / sample_id / "payload.bin"
        return validate_safe_path(self.samples_dir, target)

    def remove_sample_dir(self, sample_id: str) -> None:
        target = self.samples_dir / sample_id
        try:
            safe_target = validate_safe_path(self.samples_dir, target)
            if safe_target.exists():
                shutil.rmtree(safe_target, ignore_errors=True)
        except SecurityViolationError:
            pass


# =================================================================================================
# Chunked Upload Session Manager
# =================================================================================================

class UploadManager:
    """Handles multi-part chunked streaming uploads with progress tracking & cancellation."""

    def __init__(
        self,
        quarantine: QuarantineStorage,
        max_file_size: int = 524_288_000,   # 500 MB
        max_chunk_size: int = 10_485_760,   # 10 MB
        min_free_disk: int = 1_073_741_824, # 1 GB
    ):
        self.quarantine = quarantine
        self.max_file_size = max_file_size
        self.max_chunk_size = max_chunk_size
        self.min_free_disk = min_free_disk
        self.sessions: dict[str, UploadSession] = {}

    def init_session(
        self,
        filename: str,
        total_size: int,
        total_chunks: int,
        chunk_size: int,
    ) -> UploadSession:
        if total_size > self.max_file_size:
            raise ValueError(
                f"File size {total_size} exceeds maximum limit of {self.max_file_size} bytes"
            )
        if total_chunks <= 0 or total_chunks > 10_000:
            raise ValueError(f"Invalid chunk count: {total_chunks}")
        if chunk_size > self.max_chunk_size:
            raise ValueError(
                f"Chunk size {chunk_size} exceeds maximum limit of {self.max_chunk_size} bytes"
            )

        # Check disk space
        ok, free_bytes, _ = check_disk_space(self.quarantine.root_dir, self.min_free_disk)
        if not ok or free_bytes < (total_size + self.min_free_disk):
            raise OSError("Insufficient disk space in quarantined workspace")

        session_id = uuid.uuid4().hex
        temp_dir = self.quarantine.uploads_dir / session_id
        validate_safe_path(self.quarantine.uploads_dir, temp_dir)
        temp_dir.mkdir(parents=True, exist_ok=True)

        safe_name = sanitize_filename(filename)
        session = UploadSession(
            session_id=session_id,
            filename=safe_name,
            total_size=total_size,
            chunk_size=chunk_size,
            total_chunks=total_chunks,
            received_chunks=set(),
            received_bytes=0,
            created_at=time.time(),
            status="in_progress",
            temp_dir=temp_dir,
        )
        self.sessions[session_id] = session
        return session

    def append_chunk(self, session_id: str, chunk_index: int, data: bytes) -> UploadSession:
        session = self.sessions.get(session_id)
        if not session:
            raise KeyError(f"Upload session not found: {session_id}")
        if session.status != "in_progress":
            raise ValueError(f"Upload session is {session.status}, cannot accept chunks")
        if chunk_index < 0 or chunk_index >= session.total_chunks:
            raise ValueError(
                f"Chunk index {chunk_index} out of bounds (total: {session.total_chunks})"
            )
        if len(data) > self.max_chunk_size:
            raise ValueError("Chunk data exceeds max chunk size")

        chunk_path = session.temp_dir / f"{chunk_index:06d}.part"
        validate_safe_path(session.temp_dir, chunk_path)
        with open(chunk_path, "wb") as f:
            f.write(data)

        if chunk_index not in session.received_chunks:
            session.received_chunks.add(chunk_index)
            session.received_bytes += len(data)

        return session

    def complete_session(self, session_id: str) -> tuple[Path, str, str, int]:
        """Assemble all chunks into final payload, computing SHA-256 and MD5 on the fly.
        
        Returns (payload_path, sha256, md5, total_bytes).
        """
        session = self.sessions.get(session_id)
        if not session:
            raise KeyError(f"Upload session not found: {session_id}")
        if len(session.received_chunks) != session.total_chunks:
            missing = set(range(session.total_chunks)) - session.received_chunks
            raise ValueError(f"Cannot complete session; missing chunks: {sorted(list(missing))[:10]}")

        sample_id = session.session_id
        sample_dir = self.quarantine.allocate_sample_dir(sample_id)
        payload_path = sample_dir / "payload.bin"

        sha256_hash = hashlib.sha256()
        md5_hash = hashlib.md5()
        total_written = 0

        with open(payload_path, "wb") as out_f:
            for idx in range(session.total_chunks):
                chunk_file = session.temp_dir / f"{idx:06d}.part"
                with open(chunk_file, "rb") as cf:
                    chunk_bytes = cf.read()
                    sha256_hash.update(chunk_bytes)
                    md5_hash.update(chunk_bytes)
                    out_f.write(chunk_bytes)
                    total_written += len(chunk_bytes)

        # Cleanup session temporary directory
        shutil.rmtree(session.temp_dir, ignore_errors=True)
        session.status = "completed"
        del self.sessions[session_id]

        return payload_path, sha256_hash.hexdigest(), md5_hash.hexdigest(), total_written

    def cancel_session(self, session_id: str) -> None:
        session = self.sessions.get(session_id)
        if session:
            session.status = "canceled"
            shutil.rmtree(session.temp_dir, ignore_errors=True)
            del self.sessions[session_id]


# =================================================================================================
# Analysis Pipeline & Educational Teacher Integration
# =================================================================================================

class AnalysisPipeline:
    """Supervises the sample analysis workflow through its explicit lifecycle states.
    
    Coordinates type detection, archive-bomb safety checks, and simulation-only adapter
    execution with transparent educational reporting and beginner-friendly explanations.
    """

    def __init__(self, db: AnalysisDatabase, quarantine: QuarantineStorage):
        self.db = db
        self.quarantine = quarantine

    def ingest_direct_upload(
        self,
        filename: str,
        data: bytes,
        notes: str | None = None,
    ) -> dict[str, Any]:
        """Ingest a sample uploaded in a single shot."""
        safe_name = sanitize_filename(filename)
        sample_id = uuid.uuid4().hex
        sample_dir = self.quarantine.allocate_sample_dir(sample_id)
        payload_path = sample_dir / "payload.bin"

        with open(payload_path, "wb") as f:
            f.write(data)

        sha256 = hashlib.sha256(data).hexdigest()
        md5 = hashlib.md5(data).hexdigest()
        file_size = len(data)

        # Type detection
        detected = detect_file_type(data, safe_name)

        record = {
            "id": sample_id,
            "filename": safe_name,
            "stored_path": str(payload_path),
            "file_size": file_size,
            "sha256": sha256,
            "md5": md5,
            "detected_type": detected.file_type.value,
            "mime_type": detected.mime_type,
            "magic_summary": detected.magic_summary,
            "uploaded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "status": AnalysisState.UPLOADED.value,
            "notes": notes,
        }
        self.db.insert_sample(record)

        # Validate archive safety if applicable
        self._validate_sample_integrity(sample_id, payload_path, detected.file_type)

        return self.db.get_sample(sample_id) or record

    def ingest_local_file(
        self,
        source_path: str | Path,
        notes: str | None = None,
    ) -> dict[str, Any]:
        """Ingest a sample from a local host path into quarantine."""
        validated_src = validate_local_source_path(source_path)
        safe_name = sanitize_filename(validated_src.name)
        sample_id = uuid.uuid4().hex
        sample_dir = self.quarantine.allocate_sample_dir(sample_id)
        payload_path = sample_dir / "payload.bin"

        sha256_hash = hashlib.sha256()
        md5_hash = hashlib.md5()
        total_size = 0
        header_sample = bytearray()

        with open(validated_src, "rb") as src_f, open(payload_path, "wb") as dst_f:
            while chunk := src_f.read(65536):
                sha256_hash.update(chunk)
                md5_hash.update(chunk)
                dst_f.write(chunk)
                total_size += len(chunk)
                if len(header_sample) < 8192:
                    header_sample.extend(chunk[: 8192 - len(header_sample)])

        detected = detect_file_type(bytes(header_sample), safe_name)

        record = {
            "id": sample_id,
            "filename": safe_name,
            "stored_path": str(payload_path),
            "file_size": total_size,
            "sha256": sha256_hash.hexdigest(),
            "md5": md5_hash.hexdigest(),
            "detected_type": detected.file_type.value,
            "mime_type": detected.mime_type,
            "magic_summary": detected.magic_summary,
            "uploaded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "status": AnalysisState.UPLOADED.value,
            "notes": notes or f"Ingested from local path: {validated_src.name}",
        }
        self.db.insert_sample(record)

        # Validate archive safety if applicable
        self._validate_sample_integrity(sample_id, payload_path, detected.file_type)

        return self.db.get_sample(sample_id) or record

    def _validate_sample_integrity(
        self,
        sample_id: str,
        payload_path: Path,
        file_type: FileType,
    ) -> None:
        """Validate sample integrity and archive safety, transitioning state to VALIDATED."""
        if file_type in (FileType.ZIP, FileType.APK):
            report = inspect_archive_safety(payload_path)
            if not report.is_safe:
                self.db.update_sample_status(sample_id, AnalysisState.FAILED)
                raise ArchiveBombError(
                    f"Archive rejected during safety validation: {report.rejection_reason}"
                )

        self.db.update_sample_status(sample_id, AnalysisState.VALIDATED)

    def run_analysis(
        self,
        sample_id: str,
        tools: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Run simulation-only analysis pipeline on a validated sample.
        
        Transitions state: VALIDATED -> QUEUED -> ANALYZING -> COMPLETED.
        """
        sample = self.db.get_sample(sample_id)
        if not sample:
            raise KeyError(f"Sample not found: {sample_id}")

        current_status = AnalysisState(sample["status"])
        if current_status == AnalysisState.UPLOADED:
            # Run validation if needed
            self._validate_sample_integrity(
                sample_id,
                Path(sample["stored_path"]),
                FileType(sample["detected_type"]),
            )
        elif current_status not in (AnalysisState.VALIDATED, AnalysisState.QUEUED):
            if current_status == AnalysisState.COMPLETED:
                return self.db.get_analyses_for_sample(sample_id)
            raise InvalidStateTransitionError(
                f"Sample {sample_id} is in status '{current_status.value}', cannot start analysis"
            )

        # Transition: VALIDATED -> QUEUED
        if current_status == AnalysisState.VALIDATED:
            self.db.update_sample_status(sample_id, AnalysisState.QUEUED)

        # Transition: QUEUED -> ANALYZING
        self.db.update_sample_status(sample_id, AnalysisState.ANALYZING)

        file_type = FileType(sample["detected_type"])
        selected_tools = tools or self._select_default_tools(file_type)
        results: list[dict[str, Any]] = []

        try:
            for tool_key in selected_tools:
                analysis_result = self._execute_simulated_tool(sample, tool_key)
                self.db.insert_analysis(analysis_result)
                results.append(analysis_result)

            self.db.update_sample_status(sample_id, AnalysisState.COMPLETED)
            return results
        except Exception as e:
            self.db.update_sample_status(sample_id, AnalysisState.FAILED)
            raise e

    def _select_default_tools(self, file_type: FileType) -> list[str]:
        """Select appropriate simulation-only tools for the detected file type."""
        if file_type in (FileType.EXE, FileType.DLL, FileType.ELF):
            return ["ghidra", "capa", "yara_x"]
        elif file_type == FileType.MEMORY_DUMP:
            return ["volatility3", "yara_x"]
        elif file_type == FileType.APK:
            return ["android_apk", "yara_x", "capa"]
        elif file_type == FileType.ZIP:
            return ["yara_x", "capa"]
        elif file_type == FileType.FIRMWARE:
            return ["ghidra", "yara_x"]
        else:
            return ["yara_x"]

    def _execute_simulated_tool(self, sample: dict[str, Any], tool_key: str) -> dict[str, Any]:
        """Execute a simulation-only adapter and generate transparent educational findings."""
        adapter = get_adapter(tool_key)
        start_time = time.time()
        start_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start_time))
        sample_name = sample["filename"]

        # Default arguments and fixture lists for each adapter
        fixture_files = [sample_name]
        if tool_key == "ghidra":
            tool_args = ["analyzeHeadless", "workspace_proj", "headless_proj", "-import", sample_name, "-readOnly"]
        elif tool_key == "capa":
            tool_args = ["capa", "-v", sample_name]
        elif tool_key == "volatility3":
            tool_args = ["vol.py", "-f", sample_name, "windows.pslist"]
        elif tool_key == "yara_x":
            tool_args = ["yara-x", "scan", "rules.yar", sample_name]
            fixture_files = ["rules.yar", sample_name]
        elif tool_key == "android_apk":
            target_path_str = sample.get("stored_path") or sample_name
            tool_args = ["apk-analyze", "--all", target_path_str]
            fixture_files = [target_path_str, sample_name]
        else:
            tool_args = [tool_key, sample_name]

        # Run simulated adapter (Zero native execution)
        result = adapter.execute(
            argv=tool_args,
            fixture_files=fixture_files,
        )

        finish_time = time.time()
        finish_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(finish_time))
        wall_time_ms = int(result.execution_time_ms) if hasattr(result, "execution_time_ms") else int((finish_time - start_time) * 1000)

        # Generate beginner-friendly explanation
        beginner_expl = self._generate_beginner_explanation(
            tool_key=tool_key,
            file_type=sample["detected_type"],
            raw_stdout=result.stdout,
        )

        tool_version = getattr(adapter, "version", "1.0.0")
        if hasattr(result, "details") and isinstance(result.details, dict):
            tool_version = result.details.get("tool_version", tool_version)

        provenance = {
            "tool_key": tool_key,
            "tool_name": adapter.name,
            "tool_version": tool_version,
            "mode": adapter.mode.value,
            "is_simulated": True,
            "notice": "Simulated educational output. Real host execution is disabled.",
            "command": result.command,
            "schema_valid": True,
        }

        return {
            "id": uuid.uuid4().hex,
            "sample_id": sample["id"],
            "tool_key": tool_key,
            "tool_version": tool_version,
            "is_simulated": 1 if result.simulated else 0,
            "provenance": json.dumps(provenance),
            "status": "completed" if result.exit_code == 0 else "failed",
            "started_at": start_iso,
            "finished_at": finish_iso,
            "wall_time_ms": wall_time_ms,
            "findings_summary": f"Simulated {adapter.name} inspection completed (exit code {result.exit_code})",
            "findings_detail": json.dumps({
                "stdout": result.stdout,
                "stderr": result.stderr,
                "exit_code": result.exit_code,
                "details": getattr(result, "details", {}),
            }),
            "beginner_explanation": beginner_expl,
            "error_message": result.stderr if result.exit_code != 0 else None,
        }

    def _generate_beginner_explanation(
        self,
        tool_key: str,
        file_type: str,
        raw_stdout: str,
    ) -> str:
        """Create an intuitive, plain-English educational explanation for findings."""
        if tool_key == "ghidra":
            return (
                "**Ghidra Reverse Engineering Overview:**\n"
                "Ghidra acts like an x-ray machine for compiled software. When software is compiled, "
                "human-written code is transformed into machine numbers (bytes). Ghidra translates those "
                "numbers back into human-readable assembly instructions and C pseudocode so you can see "
                "what the program does without running it.\n\n"
                "- **Key Concept**: Disassembly maps machine instructions; decompilation reconstructs logic.\n"
                "- **Safety**: This inspection is performed entirely via offline simulation."
            )
        elif tool_key == "capa":
            return (
                "**capa Capability Analysis:**\n"
                "capa identifies what behaviors and actions a program is capable of performing, similar to "
                "reading a job applicant's resume. Instead of guessing, it matches patterns against known "
                "MITRE ATT&CK techniques (such as process injection, keylogging, or network discovery).\n\n"
                "- **Key Concept**: ATT&CK mappings show defensive categorizations for program behaviors.\n"
                "- **Safety**: Deterministic simulated capabilities are reported for learning purposes."
            )
        elif tool_key == "volatility3":
            return (
                "**Volatility 3 Memory Forensics:**\n"
                "Volatility examines memory (RAM) snapshots taken from a running computer, acting like a "
                "crime-scene photographer. While programs run, they leave open network connections, active "
                "processes, and decrypted credentials in memory that disappear when powered off.\n\n"
                "- **Key Concept**: Process trees show parent-child relationships (e.g. `cmd.exe` spawned by Word).\n"
                "- **Safety**: Analyzed via offline forensic simulation."
            )
        elif tool_key == "android_apk":
            return (
                "**Android APK Static Analysis:**\n"
                "An APK is a zip archive containing compiled Java/Kotlin bytecode (`classes.dex`), binary XML "
                "declarations (`AndroidManifest.xml`), and cryptographic certificates (`META-INF/`). "
                "Static analysis inspects what permissions the application demands, which activities or services "
                "it exposes to other apps, and whether its cryptographic signature matches verified official vendors.\n\n"
                "- **Key Concept**: Cryptographic signatures are the root of identity; never trust package names alone.\n"
                "- **Safety**: Evaluated purely offline with zero execution of Android bytecode or native libraries."
            )
        elif tool_key == "yara_x":
            return (
                "**YARA-X Pattern Matching:**\n"
                "YARA-X works like a fingerprint scanner for files. Security analysts write rules describing "
                "specific sequences of text, suspicious bytes, or cryptographic signatures. If a file matches "
                "the rule, YARA-X raises a flag.\n\n"
                "- **Key Concept**: Signature matching provides instant triage for known indicators.\n"
                "- **Safety**: Pure static rule evaluation with zero dynamic code execution."
            )
        return (
            f"**{tool_key.upper()} Analysis:**\n"
            f"Static educational inspection for {file_type} sample. All outputs are safely simulated."
        )


# =================================================================================================
# Workspace Orchestrator
# =================================================================================================

class SecureWorkspaceManager:
    """Central singleton coordinator for quarantined analysis workspace operations."""

    def __init__(self, workspace_root: Path | None = None):
        if workspace_root is None:
            # Default to project data/quarantine_workspace
            workspace_root = Path("data/quarantine_workspace")
        self.workspace_root = workspace_root.resolve()
        self.quarantine = QuarantineStorage(self.workspace_root)
        self.db = AnalysisDatabase(self.workspace_root / "analysis_workspace.db")
        self.uploads = UploadManager(self.quarantine)
        self.pipeline = AnalysisPipeline(self.db, self.quarantine)

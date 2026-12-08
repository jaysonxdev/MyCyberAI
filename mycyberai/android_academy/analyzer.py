"""Offline Static APK Analyzer.

Pure-Python, zero subprocesses, zero network calls, zero device connections.
Enforces strict security boundaries against ZipSlip, zip bombs, and malformed APKs.
"""

import io
import re
import os
import hashlib
import zipfile
import struct
from typing import Dict, List, Optional, Any, Set
from .models import (
    ApkAnalysisReport, Finding, PermissionInfo, AndroidComponent,
    ComponentType, SigningCertificate, Severity, Confidence, MasvsCategory
)
from .parser import parse_manifest_bytes, ParsedManifest, MAX_MANIFEST_BYTES
from .findings import create_finding


# Security Limits
MAX_APK_SIZE = 50 * 1024 * 1024  # 50 MB
MAX_ZIP_ENTRIES = 10_000
MAX_UNCOMPRESSED_TOTAL = 200 * 1024 * 1024  # 200 MB
MAX_COMPRESSION_RATIO = 100.0  # ratio limit

# Android Dangerous Permissions (API 23+)
DANGEROUS_PERMISSIONS: Set[str] = {
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.BODY_SENSORS",
    "android.permission.BODY_SENSORS_BACKGROUND",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.ACCESS_MEDIA_LOCATION",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.NEARBY_WIFI_DEVICES",
}

# Regex for sensitive token detection in assets or code
SECRET_PATTERNS = [
    (r"(AKIA[0-9A-Z]{16})", "AWS Access Key ID pattern"),
    (r"(AIza[0-9A-Za-z\-_]{20,})", "Google API Key pattern"),
    (r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", "Private key PEM block"),
    (r"['\"]?(?:api_key|apikey|secret_key|auth_token)['\"]?\s*[:=]\s*['\"][a-zA-Z0-9_\-]{16,}['\"]", "Plaintext API Key / Secret Token assignment")
]


def validate_apk_path_safe(entry_name: str):
    """Prevent ZipSlip and path traversal vulnerabilities."""
    normalized = entry_name.replace("\\", "/")
    if (not normalized or "\0" in normalized or normalized.startswith("/")
            or ":" in normalized or ".." in normalized.split("/")):
        raise ValueError(f"ZipSlip attempt detected in archive entry: {entry_name}")



def _preflight_directory(data):
    """Count directory records before ZipFile allocates its member objects."""
    end = data.rfind(b"PK\x05\x06", max(0, len(data)-65557))
    if end < 0 or end + 22 > len(data):
        raise ValueError("Missing ZIP end record")
    _, disk, directory_disk, on_disk, total, length, offset, comment = struct.unpack_from("<4sHHHHIIH", data, end)
    if disk or directory_disk or on_disk != total or total == 65535 or offset == 0xffffffff or length == 0xffffffff:
        raise ValueError("Multi-disk and ZIP64 APKs are not supported")
    if total > MAX_ZIP_ENTRIES or end + 22 + comment != len(data) or offset + length != end:
        raise ValueError("Invalid ZIP directory bounds or entry count limit")
    pos = offset
    count = 0
    while pos < end:
        if pos + 46 > end or data[pos:pos+4] != b"PK\x01\x02":
            raise ValueError("Malformed ZIP directory entry")
        name, extra, comment = struct.unpack_from("<HHH", data, pos+28)
        if name > 1024 or b"\0" in data[pos+46:pos+46+name]:
            raise ValueError("ZIP directory filename length or NUL rejected")
        pos += 46 + name + extra + comment
        count += 1
        if pos > end or count > MAX_ZIP_ENTRIES:
            raise ValueError("ZIP directory exceeds bounds or entry count limit")
    if count != total:
        raise ValueError("ZIP directory count mismatch")


class ApkStaticAnalyzer:
    """Read-only offline APK analyzer."""

    def __init__(self, apk_source: Any, filename: str = "sample.apk"):
        """Initialize with either a file path (str) or raw bytes."""
        if isinstance(apk_source, str):
            if not os.path.isfile(apk_source):
                raise FileNotFoundError(f"APK file not found: {apk_source}")
            file_size = os.path.getsize(apk_source)
            if file_size > MAX_APK_SIZE:
                raise ValueError(f"APK file size ({file_size} bytes) exceeds 50 MB limit.")
            with open(apk_source, "rb") as f:
                self.raw_data = f.read(MAX_APK_SIZE + 1)
            if len(self.raw_data) > MAX_APK_SIZE:
                raise ValueError("APK grew beyond the size limit during read")
            self.filename = os.path.basename(apk_source)
        elif isinstance(apk_source, (bytes, bytearray)):
            if len(apk_source) > MAX_APK_SIZE:
                raise ValueError(f"APK data ({len(apk_source)} bytes) exceeds 50 MB limit.")
            self.raw_data = bytes(apk_source)
            self.filename = filename
        else:
            raise TypeError("apk_source must be a file path string or raw bytes.")

        self.sha256 = hashlib.sha256(self.raw_data).hexdigest()

    def analyze(self) -> ApkAnalysisReport:
        """Perform static analysis on the APK archive."""
        findings: List[Finding] = []
        manifest_data: Optional[ParsedManifest] = None
        signing_info = SigningCertificate(details={"verification_status": "NOT_PERFORMED", "signature_artifacts": []})
        analysis_notes = ["Offline manifest and limited text inspection only; no code execution, resource resolution, or cryptographic signature verification."]
        debug_marker = False

        _preflight_directory(self.raw_data)
        try:
            with zipfile.ZipFile(io.BytesIO(self.raw_data), "r") as zf:
                # 1. Archive structural inspection & decompression safety
                infolist = zf.infolist()
                if len(infolist) > MAX_ZIP_ENTRIES:
                    raise ValueError(f"Archive entry count ({len(infolist)}) exceeds limit ({MAX_ZIP_ENTRIES}).")

                total_uncompressed = 0
                has_manifest = False
                has_signature_files = False
                raw_manifest_bytes = b""
                text_snippets_to_scan: List[str] = []

                seen = set()
                for info in infolist:
                    canonical = "/".join(part for part in info.filename.replace("\\", "/").split("/") if part not in ("", "."))
                    if canonical in seen:
                        raise ValueError("Duplicate archive entry: " + info.filename)
                    seen.add(canonical)
                    if info.flag_bits & 1 or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                        raise ValueError("Encrypted or unsupported ZIP compression")
                    if info.file_size and not info.compress_size:
                        raise ValueError("Invalid ZIP size metadata")
                    if info.filename == "AndroidManifest.xml" and info.file_size > MAX_MANIFEST_BYTES:
                        raise ValueError("Manifest exceeds size limit")
                    # ZipSlip defense
                    validate_apk_path_safe(info.filename)

                    # Symlink rejection (0o120000 Unix symlink bit)
                    mode = (info.external_attr >> 16) & 0o170000
                    if mode == 0o120000:
                        raise ValueError(f"Symbolic links in APK are rejected: {info.filename}")

                    # Compression ratio check for zip-bomb defense
                    total_uncompressed += info.file_size
                    if total_uncompressed > MAX_UNCOMPRESSED_TOTAL:
                        raise ValueError(f"Total uncompressed size exceeds limit ({MAX_UNCOMPRESSED_TOTAL} bytes).")

                    if info.compress_size > 0:
                        ratio = info.file_size / info.compress_size
                        if ratio > MAX_COMPRESSION_RATIO and info.file_size > 1024 * 1024:
                            raise ValueError(f"Excessive compression ratio ({ratio:.1f}:1) detected for {info.filename}.")

                # Validate all metadata before decompressing any member.
                scan_budget = 2 * 1024 * 1024
                for info in infolist:
                    # Manifest inspection
                    if info.filename == "AndroidManifest.xml":
                        has_manifest = True
                        with zf.open(info) as member:
                            raw_manifest_bytes = member.read(MAX_MANIFEST_BYTES + 1)
                        if len(raw_manifest_bytes) > MAX_MANIFEST_BYTES:
                            raise ValueError("Manifest exceeds size limit")

                    # Signature inspection
                    if info.filename.startswith("META-INF/"):
                        if info.filename.endswith((".RSA", ".DSA", ".EC", ".SF")):
                            has_signature_files = True
                            signing_info.details["signature_artifacts"].append(info.filename)
                            # Text markers are observations, never a parsed or verified certificate.
                            if info.file_size <= 1024 * 1024:
                                with zf.open(info) as member:
                                    sig_bytes = member.read(1024 * 1024 + 1)
                                debug_marker |= b"Android Debug" in sig_bytes

                    # Extract sample text from assets or strings.xml for secret scanning
                    if info.filename.startswith("assets/") or info.filename.endswith((".json", ".xml", ".properties")):
                        if info.file_size < 1024 * 512 and info.file_size <= scan_budget:  # max 512KB per file scan
                            with zf.open(info) as member:
                                content = member.read(min(scan_budget, 512 * 1024) + 1).decode("utf-8", errors="ignore")
                            scan_budget -= info.file_size
                            text_snippets_to_scan.append(f"[{info.filename}] {content}")

                # 2. Manifest analysis
                if not has_manifest:
                    raise ValueError("APK does not contain AndroidManifest.xml")

                manifest_data = parse_manifest_bytes(raw_manifest_bytes)
                analysis_notes.extend(manifest_data.warnings)
                analysis_notes.append("Asset scanning is capped at 512 KiB per member and 2 MiB total; unscanned content is not cleared.")

                # 3. Secret pattern scanning in scanned snippets
                all_text = "\n".join(text_snippets_to_scan)
                for pattern, desc in SECRET_PATTERNS:
                    matches = re.findall(pattern, all_text)
                    if matches:
                        match_sample = matches[0] if isinstance(matches[0], str) else matches[0][0]
                        masked = match_sample[:6] + "..." + match_sample[-4:] if len(match_sample) > 10 else "***"
                        findings.append(create_finding(
                            "AND-SEC-011",
                            evidence_source=f"APK Asset Scan: {desc} (Sample: {masked})"
                        ))
                        break

        except zipfile.BadZipFile as e:
            raise ValueError(f"Malformed or corrupt APK ZIP archive: {str(e)}")

        # 4. Generate structured findings based on manifest and signing metadata
        if manifest_data.is_debuggable:
            findings.append(create_finding(
                "AND-SEC-001",
                evidence_source="AndroidManifest.xml: <application android:debuggable='true'>"
            ))

        if manifest_data.uses_cleartext_traffic:
            findings.append(create_finding(
                "AND-SEC-002",
                evidence_source="AndroidManifest.xml: <application android:usesCleartextTraffic='true'>"
            ))

        if manifest_data.allows_backup:
            findings.append(create_finding(
                "AND-SEC-003",
                evidence_source="AndroidManifest.xml: <application android:allowBackup='true'>"
            ))

        # Exported component findings
        for act in manifest_data.activities:
            if act.get("exported") and not act.get("permission"):
                findings.append(create_finding(
                    "AND-SEC-004",
                    evidence_source=f"Activity '{act.get('name')}' is exported without android:permission."
                ))

        for rec in manifest_data.receivers:
            if rec.get("exported") and not rec.get("permission"):
                findings.append(create_finding(
                    "AND-SEC-005",
                    evidence_source=f"BroadcastReceiver '{rec.get('name')}' is exported without android:permission."
                ))

        for srv in manifest_data.services:
            if srv.get("exported") and not srv.get("permission"):
                findings.append(create_finding(
                    "AND-SEC-006",
                    evidence_source=f"Service '{srv.get('name')}' is exported without android:permission."
                ))

        for prv in manifest_data.providers:
            if prv.get("exported") and not (prv.get("permission") or prv.get("read_permission") or prv.get("write_permission")):
                findings.append(create_finding(
                    "AND-SEC-007",
                    evidence_source=f"ContentProvider '{prv.get('name')}' is exported without access permissions."
                ))

        # Permission analysis (distinguishing dangerous permissions without accusing app of being malware)
        permissions_info: List[PermissionInfo] = []
        dangerous_detected: List[str] = []
        for p in manifest_data.permissions:
            p_name = p.get("name", "")
            is_dang = p_name in DANGEROUS_PERMISSIONS
            if is_dang:
                dangerous_detected.append(p_name)
            permissions_info.append(PermissionInfo(
                name=p_name,
                protection_level="dangerous" if is_dang else ("normal" if p_name in {"android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE", "android.permission.ACCESS_WIFI_STATE", "android.permission.VIBRATE", "android.permission.WAKE_LOCK"} else "unknown"),
                is_custom=not p_name.startswith("android.permission."),
                is_dangerous=is_dang,
                description=f"Android runtime permission: {p_name}" if is_dang else f"Requested permission (protection level may require platform or declaration lookup): {p_name}"
            ))

        if dangerous_detected:
            findings.append(create_finding(
                "AND-SEC-008",
                evidence_source=f"Permissions: {', '.join(dangerous_detected[:5])}" + (f" (+{len(dangerous_detected)-5} more)" if len(dangerous_detected) > 5 else ""),
                custom_explanation=(
                    f"The application requests {len(dangerous_detected)} dangerous runtime permissions: "
                    f"{', '.join(dangerous_detected[:4])}. "
                    "Note: Requesting dangerous permissions is standard functionality for many mobile apps and does NOT indicate malice. "
                    "Confirm the application requires these capabilities for its core functionality."
                )
            ))

        # Signing checks
        if debug_marker:
            findings.append(create_finding(
                "AND-SEC-009",
                evidence_source="Unverified Android Debug text marker in META-INF; no certificate identity or signature validated"
            ))

        if not has_signature_files:
            findings.append(create_finding(
                "AND-SEC-010",
                evidence_source="META-INF: Missing standard v1 JAR signature files (.RSA/.DSA/.SF)"
            ))

        # Build component models
        components_list: List[AndroidComponent] = []
        for a in manifest_data.activities:
            components_list.append(AndroidComponent(
                name=a.get("name", ""),
                component_type=ComponentType.ACTIVITY,
                exported=a.get("exported", False),
                permission=a.get("permission"),
                intent_filters=a.get("intent_filters", [])
            ))
        for s in manifest_data.services:
            components_list.append(AndroidComponent(
                name=s.get("name", ""),
                component_type=ComponentType.SERVICE,
                exported=s.get("exported", False),
                permission=s.get("permission"),
                intent_filters=s.get("intent_filters", [])
            ))
        for r in manifest_data.receivers:
            components_list.append(AndroidComponent(
                name=r.get("name", ""),
                component_type=ComponentType.RECEIVER,
                exported=r.get("exported", False),
                permission=r.get("permission"),
                intent_filters=r.get("intent_filters", [])
            ))
        for p in manifest_data.providers:
            components_list.append(AndroidComponent(
                name=p.get("name", ""),
                component_type=ComponentType.PROVIDER,
                exported=p.get("exported", False),
                permission=p.get("permission") or p.get("read_permission"),
                intent_filters=p.get("intent_filters", [])
            ))

        # Calculate summary counts
        counts = {
            "CRITICAL": sum(1 for f in findings if f.severity == Severity.CRITICAL),
            "HIGH": sum(1 for f in findings if f.severity == Severity.HIGH),
            "MEDIUM": sum(1 for f in findings if f.severity == Severity.MEDIUM),
            "LOW": sum(1 for f in findings if f.severity == Severity.LOW),
            "INFO": sum(1 for f in findings if f.severity == Severity.INFO),
            "total": len(findings)
        }

        return ApkAnalysisReport(
            filename=self.filename,
            file_size_bytes=len(self.raw_data),
            sha256_hash=self.sha256,
            package_name=manifest_data.package_name or "unknown.package",
            version_code=manifest_data.version_code,
            version_name=manifest_data.version_name,
            min_sdk_version=manifest_data.min_sdk_version,
            target_sdk_version=manifest_data.target_sdk_version,
            compile_sdk_version=manifest_data.compile_sdk_version,
            is_debuggable=manifest_data.is_debuggable,
            allows_backup=manifest_data.allows_backup,
            uses_cleartext_traffic=manifest_data.uses_cleartext_traffic,
            permissions=permissions_info,
            components=components_list,
            signing_info=signing_info,
            findings=findings,
            analysis_notes=analysis_notes,
            summary_counts=counts
        )

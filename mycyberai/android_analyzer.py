"""Android APK Security & Malware Investigation Engine for MyCyberAI.

Provides:
1. Safe offline static APK analysis (Manifest, Permissions, Certs, Dex strings, Native libs).
2. Evidence-based Official vs Third-Party vs Impersonation provenance classification.
3. Transparent, explainable malware indicator correlation engine with confidence & benign rationales.
4. Read-only Android USB / ADB device inspection preparation (zero-trust, non-destructive).
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import struct
import time
import zipfile
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from .adapters.registry import get_adapter
from .teaching_session import simplify_progressive


# =================================================================================================
# Enumerations and Data Structures
# =================================================================================================

class ProvenanceStatus(str, Enum):
    VERIFIED_OFFICIAL = "VERIFIED_OFFICIAL"
    KNOWN_INSTALLER = "KNOWN_INSTALLER"
    THIRD_PARTY_SIDELOADED = "THIRD_PARTY_SIDELOADED"
    IDENTITY_MISMATCH = "IDENTITY_MISMATCH"
    UNKNOWN_INSUFFICIENT_EVIDENCE = "UNKNOWN_INSUFFICIENT_EVIDENCE"


class FindingSeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class FindingConfidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class AdbDeviceState(str, Enum):
    DEVICE = "device"
    UNAUTHORIZED = "unauthorized"
    OFFLINE = "offline"
    NO_DEVICE = "no_device"


@dataclass(frozen=True)
class AppIdentityReference:
    package_name: str
    app_label: str
    vendor_name: str
    official_sha256_cert: str
    official_store_url: str
    description: str


@dataclass
class AndroidComponent:
    component_type: str  # activity, service, receiver, provider
    name: str
    exported: bool
    permission: str | None = None


@dataclass
class ApkStaticReport:
    sha256: str
    md5: str
    file_size: int
    package_name: str
    app_label: str
    version_code: str
    version_name: str
    min_sdk: str
    target_sdk: str
    signing_cert_sha256: str
    signing_cert_sha1: str
    is_debug_signed: bool
    permissions: list[str]
    dangerous_permissions: list[str]
    special_permissions: list[str]
    components: list[AndroidComponent]
    exported_components_count: int
    native_libraries: dict[str, list[str]]  # abi -> list of .so files
    suspicious_dex_strings: list[str]
    provenance: ProvenanceStatus
    provenance_details: str
    findings: list[dict[str, Any]]
    analysis_time_ms: int

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["provenance"] = self.provenance.value
        return d


@dataclass
class MalwareFinding:
    id: str
    title: str
    severity: FindingSeverity
    evidence: str
    detection_method: str
    confidence: FindingConfidence
    limitations: str
    benign_explanations: list[str]
    recommended_manual_verification: str

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["confidence"] = self.confidence.value
        return d


# =================================================================================================
# Curated Official Application Reference Database
# =================================================================================================

OFFICIAL_APP_REFERENCES: dict[str, AppIdentityReference] = {
    "com.whatsapp": AppIdentityReference(
        package_name="com.whatsapp",
        app_label="WhatsApp",
        vendor_name="WhatsApp LLC (Meta)",
        official_sha256_cert="38a0f7d50554a5821633d3ab52216a69bc1e7308d7c42c34e4772d1ec5e1045a",
        official_store_url="https://play.google.com/store/apps/details?id=com.whatsapp",
        description="Official encrypted messaging client by WhatsApp LLC.",
    ),
    "org.thoughtcrime.securesms": AppIdentityReference(
        package_name="org.thoughtcrime.securesms",
        app_label="Signal",
        vendor_name="Signal Foundation",
        official_sha256_cert="29f34e5f27f21172140469613fa716e01a1f997b6041499e1f912c55f5f02662",
        official_store_url="https://play.google.com/store/apps/details?id=org.thoughtcrime.securesms",
        description="Official private messenger by Signal Foundation.",
    ),
    "org.telegram.messenger": AppIdentityReference(
        package_name="org.telegram.messenger",
        app_label="Telegram",
        vendor_name="Telegram FZ-LLC",
        official_sha256_cert="bb16b6703b4131557ad023b379e43a9032be556d05f013d3ea6c60fe691b0596",
        official_store_url="https://play.google.com/store/apps/details?id=org.telegram.messenger",
        description="Official cloud-based instant messaging client.",
    ),
    "com.google.android.apps.authenticator2": AppIdentityReference(
        package_name="com.google.android.apps.authenticator2",
        app_label="Google Authenticator",
        vendor_name="Google LLC",
        official_sha256_cert="325e84a2d6b5837580464d12233b429f023fb040d00772e14554d3e21ecd4b40",
        official_store_url="https://play.google.com/store/apps/details?id=com.google.android.apps.authenticator2",
        description="Two-factor authentication code generator by Google.",
    ),
    "com.android.chrome": AppIdentityReference(
        package_name="com.android.chrome",
        app_label="Google Chrome",
        vendor_name="Google LLC",
        official_sha256_cert="38918a453d07199354f8b19af05ec6562ced5788da1528ec4c274b5bc0ad0b36",
        official_store_url="https://play.google.com/store/apps/details?id=com.android.chrome",
        description="Web browser developed by Google.",
    ),
    "org.mozilla.firefox": AppIdentityReference(
        package_name="org.mozilla.firefox",
        app_label="Firefox",
        vendor_name="Mozilla",
        official_sha256_cert="2b8a7b3e100344d2d4806a64f51e18bf68f6354143a411b4334f5dd6531505cd",
        official_store_url="https://play.google.com/store/apps/details?id=org.mozilla.firefox",
        description="Open source web browser by Mozilla Foundation.",
    ),
    "com.duckduckgo.mobile.android": AppIdentityReference(
        package_name="com.duckduckgo.mobile.android",
        app_label="DuckDuckGo Privacy Browser",
        vendor_name="DuckDuckGo",
        official_sha256_cert="e0ad6f54f767857fa2384a86161494e5e79ff32f6a73c09f6df61531e21b7218",
        official_store_url="https://play.google.com/store/apps/details?id=com.duckduckgo.mobile.android",
        description="Privacy-focused mobile web browser.",
    ),
}

DANGEROUS_PERMISSIONS = {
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
    "android.permission.CALL_PHONE",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.BODY_SENSORS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
}

SPECIAL_SENSITIVE_PERMISSIONS = {
    "android.permission.SYSTEM_ALERT_WINDOW": "Allows displaying floating overlays over other apps (frequently abused for tapjacking/phishing).",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "Allows intercepting user keystrokes, reading on-screen contents, and clicking buttons automatically.",
    "android.permission.REQUEST_INSTALL_PACKAGES": "Allows requesting installation of other APKs (dropper / loader capability).",
    "android.permission.PACKAGE_USAGE_STATS": "Allows monitoring which apps the user opens in real-time.",
    "android.permission.RECEIVE_BOOT_COMPLETED": "Allows app to start automatically upon device power-on.",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "Allows broad access to shared device storage.",
    "android.permission.WRITE_SETTINGS": "Allows modifying system settings without user confirmation.",
}


# =================================================================================================
# Pure-Python Android Binary XML (AXML) & APK Static Parser
# =================================================================================================

class AndroidApkParser:
    """Zero-dependency, offline static parser for Android APK packages."""

    @staticmethod
    def parse_string_pool(data: bytes, offset: int) -> tuple[list[str], int]:
        """Extract strings from an AXML string pool chunk."""
        if len(data) < offset + 28:
            return [], offset
        chunk_type, chunk_size = struct.unpack_from("<II", data, offset)
        if chunk_type != 0x001C0001:
            return [], offset + chunk_size

        string_count, style_count, flags, strings_start = struct.unpack_from("<IIII", data, offset + 8)
        is_utf8 = bool(flags & (1 << 8))

        string_offsets = []
        for i in range(string_count):
            str_off = struct.unpack_from("<I", data, offset + 28 + (i * 4))[0]
            string_offsets.append(str_off)

        strings = []
        base_str_offset = offset + strings_start
        for off in string_offsets:
            p = base_str_offset + off
            if p >= len(data):
                strings.append("")
                continue
            if is_utf8:
                # UTF-8 length byte
                try:
                    str_len = data[p + 1]
                    s = data[p + 2: p + 2 + str_len].decode("utf-8", errors="replace")
                except Exception:
                    s = ""
            else:
                # UTF-16LE
                try:
                    str_len = struct.unpack_from("<H", data, p)[0] * 2
                    s = data[p + 2: p + 2 + str_len].decode("utf-16le", errors="replace")
                except Exception:
                    s = ""
            strings.append(s)

        return strings, offset + chunk_size

    @classmethod
    def parse_axml_manifest(cls, data: bytes) -> dict[str, Any]:
        """Parse AndroidManifest.xml binary XML (AXML) structure into high-level metadata."""
        if len(data) < 8 or data[:4] != b"\x03\x00\x08\x00":
            # Attempt plain-text fallback if uncompiled
            return cls._fallback_parse_plaintext_manifest(data)

        parsed: dict[str, Any] = {
            "package_name": "unknown.package",
            "app_label": "",
            "version_code": "1",
            "version_name": "1.0",
            "min_sdk": "1",
            "target_sdk": "1",
            "permissions": [],
            "components": [],
        }

        offset = 8
        strings: list[str] = []

        while offset < len(data) - 8:
            chunk_type, chunk_size = struct.unpack_from("<II", data, offset)
            if chunk_size <= 0 or offset + chunk_size > len(data):
                break

            if chunk_type == 0x001C0001:  # String pool
                strings, _ = cls.parse_string_pool(data, offset)
            elif chunk_type == 0x00100102:  # START_ELEMENT
                if len(data) >= offset + 36:
                    line_no, comment_idx, ns_idx, name_idx = struct.unpack_from("<IIII", data, offset + 8)
                    attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, offset + 24)
                    elem_name = strings[name_idx] if name_idx < len(strings) else ""

                    attrs: dict[str, str] = {}
                    cur_attr_off = offset + attr_start
                    for _ in range(attr_count):
                        if cur_attr_off + 20 > len(data):
                            break
                        a_ns, a_name, a_raw_val, a_type, a_data = struct.unpack_from("<IIIII", data, cur_attr_off)
                        attr_key = strings[a_name] if a_name < len(strings) else ""
                        attr_val = strings[a_raw_val] if (a_raw_val < len(strings) and a_raw_val != 0xFFFFFFFF) else str(a_data)
                        if attr_key:
                            attrs[attr_key] = attr_val
                        cur_attr_off += attr_size or 20

                    # Process Manifest element
                    if elem_name == "manifest":
                        if "package" in attrs:
                            parsed["package_name"] = attrs["package"]
                        if "versionCode" in attrs:
                            parsed["version_code"] = attrs["versionCode"]
                        if "versionName" in attrs:
                            parsed["version_name"] = attrs["versionName"]
                    elif elem_name == "uses-sdk":
                        if "minSdkVersion" in attrs:
                            parsed["min_sdk"] = attrs["minSdkVersion"]
                        if "targetSdkVersion" in attrs:
                            parsed["target_sdk"] = attrs["targetSdkVersion"]
                    elif elem_name in ("uses-permission", "uses-permission-sdk-23"):
                        perm = attrs.get("name", "")
                        if perm and perm not in parsed["permissions"]:
                            parsed["permissions"].append(perm)
                    elif elem_name in ("activity", "service", "receiver", "provider"):
                        comp_name = attrs.get("name", "")
                        exported_raw = attrs.get("exported", "false")
                        is_exported = exported_raw.lower() in ("true", "1")
                        perm_req = attrs.get("permission", None)
                        if comp_name:
                            parsed["components"].append(
                                AndroidComponent(
                                    component_type=elem_name,
                                    name=comp_name,
                                    exported=is_exported,
                                    permission=perm_req,
                                )
                            )
                    elif elem_name == "application":
                        if "label" in attrs:
                            parsed["app_label"] = attrs["label"]

            offset += chunk_size

        return parsed

    @classmethod
    def _fallback_parse_plaintext_manifest(cls, data: bytes) -> dict[str, Any]:
        """Fallback regex parser for plain-text XML or synthetic test manifests."""
        text = data.decode("utf-8", errors="replace")
        pkg = re.search(r'package=["\']([^"\']+)["\']', text)
        v_code = re.search(r'android:versionCode=["\']([^"\']+)["\']', text)
        v_name = re.search(r'android:versionName=["\']([^"\']+)["\']', text)
        min_sdk = re.search(r'android:minSdkVersion=["\']([^"\']+)["\']', text)
        tgt_sdk = re.search(r'android:targetSdkVersion=["\']([^"\']+)["\']', text)
        perms = re.findall(r'<uses-permission[^>]+android:name=["\']([^"\']+)["\']', text)

        components: list[AndroidComponent] = []
        for c_type in ("activity", "service", "receiver", "provider"):
            for m in re.finditer(rf'<{c_type}[^>]+android:name=["\']([^"\']+)["\']([^>]*)>', text):
                c_name = m.group(1)
                rest = m.group(2)
                exp_match = re.search(r'android:exported=["\']([^"\']+)["\']', rest)
                is_exp = bool(exp_match and exp_match.group(1).lower() == "true")
                perm_match = re.search(r'android:permission=["\']([^"\']+)["\']', rest)
                perm_val = perm_match.group(1) if perm_match else None
                components.append(AndroidComponent(component_type=c_type, name=c_name, exported=is_exp, permission=perm_val))

        return {
            "package_name": pkg.group(1) if pkg else "unknown.package",
            "app_label": "",
            "version_code": v_code.group(1) if v_code else "1",
            "version_name": v_name.group(1) if v_name else "1.0",
            "min_sdk": min_sdk.group(1) if min_sdk else "1",
            "target_sdk": tgt_sdk.group(1) if tgt_sdk else "1",
            "permissions": list(dict.fromkeys(perms)),
            "components": components,
        }

    @classmethod
    def inspect_apk(cls, apk_path: Path) -> ApkStaticReport:
        """Inspect an APK file statically, extracting manifest, certificates, DEX strings, and libs."""
        start_time = time.time()
        file_bytes = apk_path.read_bytes()
        file_size = len(file_bytes)
        sha256 = hashlib.sha256(file_bytes).hexdigest()
        md5 = hashlib.md5(file_bytes).hexdigest()

        cert_sha256 = "UNKNOWN"
        cert_sha1 = "UNKNOWN"
        is_debug = False
        native_libs: dict[str, list[str]] = {}
        dex_strings: list[str] = []
        manifest_meta: dict[str, Any] = {
            "package_name": "unknown.package",
            "app_label": "",
            "version_code": "1",
            "version_name": "1.0",
            "min_sdk": "1",
            "target_sdk": "1",
            "permissions": [],
            "components": [],
        }

        with zipfile.ZipFile(apk_path, "r") as zf:
            namelist = zf.namelist()

            # 1. Parse AndroidManifest.xml
            if "AndroidManifest.xml" in namelist:
                raw_manifest = zf.read("AndroidManifest.xml")
                manifest_meta = cls.parse_axml_manifest(raw_manifest)

            # 2. Extract Certificate & Signature Fingerprints
            for n in namelist:
                if n.startswith("META-INF/") and (n.endswith(".RSA") or n.endswith(".DSA") or n.endswith(".EC")):
                    cert_data = zf.read(n)
                    cert_sha256 = hashlib.sha256(cert_data).hexdigest()
                    cert_sha1 = hashlib.sha1(cert_data).hexdigest()
                    if b"Android Debug" in cert_data or b"Android" in cert_data:
                        is_debug = True
                    break

            # 3. Discover Embedded Native Libraries
            for n in namelist:
                if n.startswith("lib/") and n.endswith(".so"):
                    parts = n.split("/")
                    if len(parts) >= 3:
                        abi = parts[1]
                        so_name = parts[-1]
                        if abi not in native_libs:
                            native_libs[abi] = []
                        native_libs[abi].append(so_name)

            # 4. Extract High-Signal Strings from DEX Bytecode
            for n in namelist:
                if n.endswith(".dex"):
                    dex_data = zf.read(n)
                    susp_patterns = (
                        b"DexClassLoader", b"PathClassLoader", b"getDeviceId",
                        b"sendTextMessage", b"AccessibilityService", b"SYSTEM_ALERT_WINDOW",
                        b"su\x00", b"/system/bin/su", b"/system/xbin/su",
                        b"http://", b"https://", b"bot_token", b"telegram.org"
                    )
                    for pat in susp_patterns:
                        if pat in dex_data:
                            dex_strings.append(pat.decode("latin1", errors="replace").strip("\x00"))

        permissions = manifest_meta["permissions"]
        dang_perms = [p for p in permissions if p in DANGEROUS_PERMISSIONS]
        spec_perms = [p for p in permissions if p in SPECIAL_SENSITIVE_PERMISSIONS]
        components = manifest_meta["components"]
        exp_count = sum(1 for c in components if c.exported)

        # Classify Provenance
        pkg_name = manifest_meta["package_name"]
        provenance, prov_details = ProvenanceClassifier.classify(
            package_name=pkg_name,
            signing_cert_sha256=cert_sha256,
            is_debug_signed=is_debug,
        )

        # Correlate Malware Indicators
        findings = AndroidMalwareDetector.evaluate(
            manifest_meta=manifest_meta,
            cert_sha256=cert_sha256,
            is_debug_signed=is_debug,
            provenance=provenance,
            dex_strings=dex_strings,
            native_libs=native_libs,
        )

        elapsed_ms = int((time.time() - start_time) * 1000)

        return ApkStaticReport(
            sha256=sha256,
            md5=md5,
            file_size=file_size,
            package_name=pkg_name,
            app_label=manifest_meta.get("app_label", "") or pkg_name,
            version_code=manifest_meta.get("version_code", "1"),
            version_name=manifest_meta.get("version_name", "1.0"),
            min_sdk=manifest_meta.get("min_sdk", "1"),
            target_sdk=manifest_meta.get("target_sdk", "1"),
            signing_cert_sha256=cert_sha256,
            signing_cert_sha1=cert_sha1,
            is_debug_signed=is_debug,
            permissions=permissions,
            dangerous_permissions=dang_perms,
            special_permissions=spec_perms,
            components=components,
            exported_components_count=exp_count,
            native_libraries=native_libs,
            suspicious_dex_strings=list(dict.fromkeys(dex_strings)),
            provenance=provenance,
            provenance_details=prov_details,
            findings=[f.to_dict() for f in findings],
            analysis_time_ms=elapsed_ms,
        )


# =================================================================================================
# Provenance Classification Engine
# =================================================================================================

class ProvenanceClassifier:
    """Evaluates whether an APK is official, sideloaded, or an impersonated package."""

    @staticmethod
    def classify(
        package_name: str,
        signing_cert_sha256: str,
        is_debug_signed: bool,
        installer_package: str | None = None,
    ) -> tuple[ProvenanceStatus, str]:
        # 1. Check known reference database
        ref = OFFICIAL_APP_REFERENCES.get(package_name)
        if ref:
            # Package claims a well-known vendor identity
            if signing_cert_sha256.lower() == ref.official_sha256_cert.lower():
                return (
                    ProvenanceStatus.VERIFIED_OFFICIAL,
                    f"Verified authentic identity: Signing certificate matches official vendor reference for {ref.vendor_name}.",
                )
            else:
                return (
                    ProvenanceStatus.IDENTITY_MISMATCH,
                    f"CRITICAL IDENTITY MISMATCH: Package declares identity '{package_name}' ({ref.app_label}), "
                    f"but its signing certificate ({signing_cert_sha256[:16]}…) does NOT match official vendor "
                    f"{ref.vendor_name} ({ref.official_sha256_cert[:16]}…). Highly indicative of repacking or spoofing.",
                )

        # 2. Check for Android Debug Keys
        if is_debug_signed:
            return (
                ProvenanceStatus.THIRD_PARTY_SIDELOADED,
                "Signed with generic Android Debug / Test testkey. Typical of developer test builds or unreleased prototypes.",
            )

        # 3. Known Installer source check
        if installer_package in ("com.android.vending", "com.google.android.feedback"):
            return (
                ProvenanceStatus.KNOWN_INSTALLER,
                "Installed via Google Play Store (installer package: com.android.vending). Note: Store listing does not guarantee absence of malware.",
            )
        elif installer_package:
            return (
                ProvenanceStatus.KNOWN_INSTALLER,
                f"Installed via third-party package source: {installer_package}.",
            )

        # 4. Unknown / Sideloaded
        if signing_cert_sha256 != "UNKNOWN":
            return (
                ProvenanceStatus.THIRD_PARTY_SIDELOADED,
                "Valid certificate signature present, but package is not in the curated vendor reference database. Application was likely sideloaded.",
            )

        return (
            ProvenanceStatus.UNKNOWN_INSUFFICIENT_EVIDENCE,
            "Certificate metadata missing or unparsed. Insufficient cryptographic evidence to determine provenance.",
        )


# =================================================================================================
# Explainable Malware Indicator Engine
# =================================================================================================

class AndroidMalwareDetector:
    """Evaluates correlate static features, permissions, and code patterns into explainable findings."""

    @classmethod
    def evaluate(
        cls,
        manifest_meta: dict[str, Any],
        cert_sha256: str,
        is_debug_signed: bool,
        provenance: ProvenanceStatus,
        dex_strings: list[str],
        native_libs: dict[str, list[str]],
    ) -> list[MalwareFinding]:
        findings: list[MalwareFinding] = []
        permissions = set(manifest_meta.get("permissions", []))
        components = manifest_meta.get("components", [])

        # Finding 1: Identity Spoofing / Repackaging
        if provenance == ProvenanceStatus.IDENTITY_MISMATCH:
            findings.append(
                MalwareFinding(
                    id="AND-CRIT-001",
                    title="Package Identity Mismatch (Potential Trojan Impersonation)",
                    severity=FindingSeverity.CRITICAL,
                    evidence=f"Package '{manifest_meta.get('package_name')}' signed with certificate {cert_sha256[:16]}… differing from official vendor key.",
                    detection_method="Cryptographic Signature Cross-Verification",
                    confidence=FindingConfidence.HIGH,
                    limitations="Custom corporate forks or regional variants may occasionally use alternative corporate keys.",
                    benign_explanations=[
                        "OEM-customized build pre-installed with carrier vendor key.",
                        "Developer test build signed with internal staging certificate.",
                    ],
                    recommended_manual_verification="Inspect strings and API endpoints in decompiled code to confirm whether traffic routes to legitimate vendor endpoints or rogue C2 servers.",
                )
            )

        # Finding 2: Banking Trojan / Overlay Attack Pattern
        has_overlay = "android.permission.SYSTEM_ALERT_WINDOW" in permissions
        has_accessibility = any(
            c.component_type == "service" and (
                c.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE" or
                "accessibility" in c.name.lower()
            )
            for c in components
        ) or "android.permission.BIND_ACCESSIBILITY_SERVICE" in permissions
        has_sms = bool(permissions.intersection({"android.permission.RECEIVE_SMS", "android.permission.READ_SMS"}))
        has_boot = "android.permission.RECEIVE_BOOT_COMPLETED" in permissions

        if has_accessibility and (has_sms or has_overlay or has_boot):
            findings.append(
                MalwareFinding(
                    id="AND-HIGH-002",
                    title="Accessibility Service with Sensitive System Capabilities",
                    severity=FindingSeverity.HIGH,
                    evidence="App requests Accessibility Service alongside Overlay (SYSTEM_ALERT_WINDOW), SMS, or Boot Auto-Start.",
                    detection_method="Multi-Permission Heuristic Correlation",
                    confidence=FindingConfidence.HIGH,
                    limitations="Static analysis verifies declaration; cannot determine whether service abuses events without decompilation.",
                    benign_explanations=[
                        "Legitimate password manager auto-filling credentials.",
                        "Automation or macro utility (e.g. Tasker, MacroDroid).",
                        "Assistive reader or accessibility tool for visually impaired users.",
                    ],
                    recommended_manual_verification="Check onAccessibilityEvent() implementation in decompiled classes to inspect what text or window events are captured.",
                )
            )

        # Finding 3: Spyware / Audio-Video-Location Siphon
        has_audio = "android.permission.RECORD_AUDIO" in permissions
        has_camera = "android.permission.CAMERA" in permissions
        has_location = bool(permissions.intersection({"android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION"}))

        if has_audio and has_camera and has_location:
            findings.append(
                MalwareFinding(
                    id="AND-MED-003",
                    title="Comprehensive Surveillance Permission Set",
                    severity=FindingSeverity.MEDIUM,
                    evidence="Simultaneous declaration of CAMERA, RECORD_AUDIO, and ACCESS_FINE_LOCATION / BACKGROUND_LOCATION.",
                    detection_method="Capability Cluster Analysis",
                    confidence=FindingConfidence.MEDIUM,
                    limitations="Permissions may be requested but only used conditionally in foreground with explicit user consent.",
                    benign_explanations=[
                        "Social media or messaging apps with live video/audio calling (e.g. Zoom, Signal).",
                        "Augmented reality (AR) navigation or field survey apps.",
                    ],
                    recommended_manual_verification="Review background service implementations to verify if sensors are activated while app is in background.",
                )
            )

        # Finding 4: Dynamic Code Loading (Dropper / Loader Indicator)
        has_dex_loader = any("DexClassLoader" in s or "PathClassLoader" in s for s in dex_strings)
        has_install_perm = "android.permission.REQUEST_INSTALL_PACKAGES" in permissions

        if has_dex_loader and has_install_perm:
            findings.append(
                MalwareFinding(
                    id="AND-HIGH-004",
                    title="Dynamic Bytecode Loading with Package Installation Rights",
                    severity=FindingSeverity.HIGH,
                    evidence="References to DexClassLoader in bytecode combined with REQUEST_INSTALL_PACKAGES permission.",
                    detection_method="Bytecode String Signature & Manifest Grant Match",
                    confidence=FindingConfidence.HIGH,
                    limitations="Frameworks like React Native or dynamic plugin architectures occasionally use class loaders legitimately.",
                    benign_explanations=[
                        "Custom enterprise app store or internal software updater.",
                        "App using dynamic feature modules or plugin architectures.",
                    ],
                    recommended_manual_verification="Trace DexClassLoader invocations in Ghidra/JADX to see if loaded payload is downloaded from an untrusted remote server.",
                )
            )

        # Finding 5: Unprotected Exported Components
        unprotected_exported = [c for c in components if c.exported and not c.permission]
        if len(unprotected_exported) >= 3:
            findings.append(
                MalwareFinding(
                    id="AND-LOW-005",
                    title="Multiple Unprotected Exported Components",
                    severity=FindingSeverity.LOW,
                    evidence=f"Found {len(unprotected_exported)} exported components without permission restrictions.",
                    detection_method="AXML Component Exposure Audit",
                    confidence=FindingConfidence.MEDIUM,
                    limitations="Main launcher activities and explicit public receivers are expected to be exported.",
                    benign_explanations=[
                        "Standard public entry points (e.g. MainActivity, deep link handlers).",
                        "Public broadcast receivers intended for system-wide notifications.",
                    ],
                    recommended_manual_verification="Ensure exported activities sanitize incoming Intent extras and do not expose sensitive internal functions.",
                )
            )

        # Finding 6: Debug Certificate in Staged Application
        if is_debug_signed:
            findings.append(
                MalwareFinding(
                    id="AND-INFO-006",
                    title="Application Signed with Android Debug Certificate",
                    severity=FindingSeverity.INFORMATIONAL,
                    evidence="Certificate contains standard Android Debug / Testkey issuer metadata.",
                    detection_method="X.509 Certificate Subject Inspection",
                    confidence=FindingConfidence.HIGH,
                    limitations="Common during local development and builds.",
                    benign_explanations=[
                        "Developer testing build directly compiled from Android Studio.",
                    ],
                    recommended_manual_verification="Verify build origin with developer to ensure it is not an unauthorized modified repack.",
                )
            )

        return findings


# =================================================================================================
# Read-Only Android USB / ADB Device Inspection Architecture
# =================================================================================================

class AdbCommandValidator:
    """Enforces strict allowlist of read-only, non-destructive ADB commands."""

    ALLOWED_PREFIXES = (
        "devices",
        "getprop ro.build.version.release",
        "getprop ro.product.model",
        "getprop ro.build.version.security_patch",
        "pm list packages -3 -f -u",
        "pm get-install-source",
        "dumpsys package",
        "settings get global install_non_market_apps",
        "settings get global development_settings_enabled",
    )

    FORBIDDEN_KEYWORDS = (
        "su", "sh", "rm", "rmdir", "delete", "uninstall",
        "reboot", "push", "chmod", "chown", "setprop", "dd", "mkfs",
        "root", "unroot", "tcpip", "reverse", "forward",
    )

    @classmethod
    def validate_command(cls, cmd: str) -> None:
        cmd_clean = cmd.strip()

        # 1. Block command injection and shell chaining metacharacters
        if re.search(r"[;&|`$><\r\n]", cmd_clean):
            raise ValueError(f"Shell metacharacters or separators forbidden in ADB command: {cmd_clean}")

        # 2. Block destructive package install attempts
        if re.search(r"\bpm\s+install\b", cmd_clean, re.IGNORECASE) or re.search(r"\badb\s+install\b", cmd_clean, re.IGNORECASE) or cmd_clean.lower().startswith("install"):
            raise ValueError("Destructive command rejected: 'install'")

        # 3. Block privileged, destructive, and administrative keywords
        for kw in cls.FORBIDDEN_KEYWORDS:
            if re.search(r"\b" + re.escape(kw) + r"\b", cmd_clean, re.IGNORECASE):
                raise ValueError(f"Destructive or privileged command rejected: '{kw}'")

        # 4. Normalize adb/shell prefix for allowlist matching
        subcmd = cmd_clean
        if subcmd.lower().startswith("adb "):
            subcmd = subcmd[4:].strip()
        if subcmd.lower().startswith("shell "):
            subcmd = subcmd[6:].strip()

        is_allowed = any(subcmd.startswith(prefix) for prefix in cls.ALLOWED_PREFIXES)
        if not is_allowed:
            raise ValueError(f"Command not in read-only ADB allowlist: '{cmd_clean}'")


class SimulatedAdbBridge:
    """Safe, offline simulated ADB device provider for testing and validation."""

    def __init__(self, device_authorized: bool = True):
        self.device_authorized = device_authorized

    def get_device_state(self) -> AdbDeviceState:
        return AdbDeviceState.DEVICE if self.device_authorized else AdbDeviceState.UNAUTHORIZED

    def query_device_info(self) -> dict[str, str]:
        if not self.device_authorized:
            raise PermissionError("Android device is unauthorized. Please accept the USB debugging prompt on the phone.")
        return {
            "model": "Pixel 7 Pro (Simulated)",
            "android_version": "14.0",
            "security_patch": "2026-10-05",
            "usb_debugging": "enabled",
            "unknown_sources": "disabled",
        }

    def inventory_packages(self) -> list[dict[str, Any]]:
        if not self.device_authorized:
            raise PermissionError("Android device is unauthorized.")
        # Returns simulated package inventory
        return [
            {
                "package_name": "com.whatsapp",
                "apk_path": "/data/app/~~a1b2c3==/com.whatsapp-x1y2z3/base.apk",
                "installer_source": "com.android.vending",
                "uid": 10182,
            },
            {
                "package_name": "org.thoughtcrime.securesms",
                "apk_path": "/data/app/~~d4e5f6==/org.thoughtcrime.securesms-u4v5w6/base.apk",
                "installer_source": "com.android.vending",
                "uid": 10195,
            },
            {
                "package_name": "com.suspicious.cryptostealer",
                "apk_path": "/data/app/~~g7h8i9==/com.suspicious.cryptostealer-r1s2t3/base.apk",
                "installer_source": "com.google.android.packageinstaller",  # Sideloaded
                "uid": 10240,
            },
        ]


class AndroidDeviceInspector:
    """Read-only device assessment manager integrating with ADB."""

    def __init__(self, bridge: SimulatedAdbBridge | None = None):
        self.bridge = bridge or SimulatedAdbBridge()

    def audit_device(self) -> dict[str, Any]:
        """Perform comprehensive, read-only device security posture assessment."""
        state = self.bridge.get_device_state()
        if state != AdbDeviceState.DEVICE:
            return {
                "status": "BLOCKED_UNAUTHORIZED",
                "state": state.value,
                "message": "Device authorization failed. Please unlock phone and authorize host ADB RSA fingerprint.",
                "remediation": "Check phone screen, toggle USB Debugging, or accept prompt.",
            }

        info = self.bridge.query_device_info()
        packages = self.bridge.inventory_packages()

        sideloaded_count = sum(1 for p in packages if p["installer_source"] != "com.android.vending")
        store_count = len(packages) - sideloaded_count

        return {
            "status": "SUCCESS",
            "device_info": info,
            "total_packages": len(packages),
            "play_store_packages": store_count,
            "sideloaded_packages": sideloaded_count,
            "packages": packages,
            "security_recommendations": [
                "Verify signing certificates for all sideloaded applications.",
                "Review apps with Background Accessibility grants.",
                "Maintain automatic Google Play Protect scanning.",
            ],
        }

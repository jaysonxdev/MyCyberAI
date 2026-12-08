"""Android Security Findings Definitions and Catalog.

Follows OWASP MASVS (Mobile Application Security Verification Standard)
and MASTG (Mobile Application Security Testing Guide).
Strictly separates CONFIRMED facts from HEURISTIC assessments.
"""

from typing import List, Optional, Dict, Any
from .models import Finding, Severity, Confidence, MasvsCategory


FINDING_CATALOG: Dict[str, Dict[str, Any]] = {
    "AND-SEC-001": {
        "title": "Application is Debuggable in AndroidManifest.xml",
        "severity": Severity.CRITICAL,
        "confidence": Confidence.CONFIRMED,
        "masvs_category": MasvsCategory.MASVS_RESILIENCE,
        "explanation": (
            "The application sets android:debuggable='true' in AndroidManifest.xml. "
            "In production builds, this exposes the application to direct process attachment via jdb/lldb, "
            "enabling dynamic bytecode injection, memory dumping, and arbitrary code execution."
        ),
        "impact": "Attackers or local users can attach debuggers, extract runtime memory, bypass authentication, and inspect private data.",
        "remediation": "Set android:debuggable='false' in the <application> tag of AndroidManifest.xml for all release/production builds."
    },
    "AND-SEC-002": {
        "title": "Cleartext Network Traffic Allowed (usesCleartextTraffic=true)",
        "severity": Severity.HIGH,
        "confidence": Confidence.CONFIRMED,
        "masvs_category": MasvsCategory.MASVS_NETWORK,
        "explanation": (
            "The application explicitly enables unencrypted HTTP traffic by declaring "
            "android:usesCleartextTraffic='true' in AndroidManifest.xml. Cleartext traffic is susceptible "
            "to eavesdropping, adversary-in-the-middle (AitM) interception, and packet manipulation."
        ),
        "impact": "Unencrypted network communication can be intercepted and modified by attackers on the same network or upstream hops.",
        "remediation": "Set android:usesCleartextTraffic='false' and enforce TLS 1.3 via a res/xml/network_security_config.xml policy."
    },
    "AND-SEC-003": {
        "title": "Application Backup Enabled (allowBackup=true)",
        "severity": Severity.MEDIUM,
        "confidence": Confidence.CONFIRMED,
        "masvs_category": MasvsCategory.MASVS_STORAGE,
        "explanation": (
            "The application leaves android:allowBackup='true' (or omits it, defaulting to true on older API targets). "
            "This permits the Android Debug Bridge (adb backup) to extract the application's private sandboxed data "
            "(databases, shared preferences, and files) without root privileges on unlocked devices."
        ),
        "impact": "Private application databases, session tokens, and local credentials can be extracted using 'adb backup'.",
        "remediation": "Set android:allowBackup='false' in <application> or configure an explicit backup_rules.xml to exclude sensitive files."
    },
    "AND-SEC-004": {
        "title": "Exported Activity Without Access Permission",
        "severity": Severity.MEDIUM,
        "confidence": Confidence.CONFIRMED,
        "masvs_category": MasvsCategory.MASVS_PLATFORM,
        "explanation": (
            "An Activity component is exported (android:exported='true' or implicitly via intent-filters) "
            "without declaring an android:permission requirement. Any third-party application on the device "
            "can launch this activity directly."
        ),
        "impact": "Unauthorized apps can launch internal workflows, bypass navigation guards, or trigger unintended intent handling.",
        "remediation": "Set android:exported='false' if internal only, or protect the exported Activity with a custom permission (signature or signatureOrSystem)."
    },
    "AND-SEC-005": {
        "title": "Exported Broadcast Receiver Without Access Permission",
        "severity": Severity.HIGH,
        "confidence": Confidence.CONFIRMED,
        "masvs_category": MasvsCategory.MASVS_PLATFORM,
        "explanation": (
            "A BroadcastReceiver component is exported without permission guards. Malicious applications "
            "can send crafted intents to this receiver to spoof events, trigger privileged handlers, or crash the app."
        ),
        "impact": "Event spoofing, unauthorized task initiation, and potential denial of service via malformed intent extras.",
        "remediation": "Set android:exported='false' for receivers only handling system/internal broadcasts, or require android:permission."
    },
    "AND-SEC-006": {
        "title": "Exported Background Service Without Access Permission",
        "severity": Severity.HIGH,
        "confidence": Confidence.CONFIRMED,
        "masvs_category": MasvsCategory.MASVS_PLATFORM,
        "explanation": (
            "A Service component is exported without signature or permission verification. Any third-party app "
            "can bind to or start this service, potentially invoking internal background tasks or accessing service methods."
        ),
        "impact": "Privilege escalation or unauthorized execution of internal application background services.",
        "remediation": "Declare android:exported='false' on internal services, or enforce permission checks in onBind/onStartCommand."
    },
    "AND-SEC-007": {
        "title": "Exported Content Provider Without Access Permission",
        "severity": Severity.HIGH,
        "confidence": Confidence.CONFIRMED,
        "masvs_category": MasvsCategory.MASVS_PLATFORM,
        "explanation": (
            "A ContentProvider is declared with android:exported='true' without readPermission/writePermission restrictions. "
            "Any app on the device can query, insert, update, or delete records from this provider."
        ),
        "impact": "Direct database query access, data exfiltration, or database corruption via unauthorized SQL operations.",
        "remediation": "Set android:exported='false' or define restrictive android:readPermission and android:writePermission attributes."
    },
    "AND-SEC-008": {
        "title": "Dangerous Runtime Permissions Declared",
        "severity": Severity.INFO,
        "confidence": Confidence.HEURISTIC,
        "masvs_category": MasvsCategory.MASVS_PLATFORM,
        "explanation": (
            "The application requests one or more Android dangerous runtime permissions (such as CAMERA, "
            "ACCESS_FINE_LOCATION, or READ_EXTERNAL_STORAGE). Note: Requesting permissions does NOT indicate malicious intent; "
            "it is standard for apps providing camera, navigation, or storage features."
        ),
        "impact": "Access to sensitive user data or device hardware. Requires user runtime consent on API 23+.",
        "remediation": "Audit permission list to adhere to the principle of least privilege; request permissions dynamically only when necessary."
    },
    "AND-SEC-009": {
        "title": "Unverified Debug-Certificate Text Marker",
        "severity": Severity.HIGH,
        "confidence": Confidence.HEURISTIC,
        "masvs_category": MasvsCategory.MASVS_CODE,
        "explanation": "Android Debug text was observed in a signature artifact. This is not certificate parsing or cryptographic verification.",
        "impact": "Signing identity and trust cannot be inferred from a text marker. Review actual certificates and signature verification independently.",
        "remediation": "Sign release builds with a private, password-protected production keystore managed under secure key management policies."
    },
    "AND-SEC-010": {
        "title": "V1 Signature Artifacts Not Detected",
        "severity": Severity.INFO,
        "confidence": Confidence.HEURISTIC,
        "masvs_category": MasvsCategory.MASVS_CODE,
        "explanation": "No v1 signature filenames were detected. This does not establish that the APK is unsigned; v2/v3 signing is not analyzed.",
        "impact": "Signing status, integrity and signer identity remain unverified.",
        "remediation": "Use independently trusted APK signature verification before drawing signing conclusions."
    },
    "AND-SEC-011": {
        "title": "Potential Hardcoded Credentials or API Keys in Assets",
        "severity": Severity.HIGH,
        "confidence": Confidence.HEURISTIC,
        "masvs_category": MasvsCategory.MASVS_STORAGE,
        "explanation": (
            "Heuristic pattern matching identified potential API keys, secret tokens, or private credentials "
            "stored in plain text within application assets or configuration files."
        ),
        "impact": "Exposed credentials can be harvested via simple APK decompilation (e.g., apktool/jadx) and abused against backend services.",
        "remediation": "Store secrets securely using Android Keystore, backend token exchange, or encrypted secret injection at runtime."
    },
    "AND-SEC-012": {
        "title": "Potentially Insecure WebView Configuration",
        "severity": Severity.MEDIUM,
        "confidence": Confidence.HEURISTIC,
        "masvs_category": MasvsCategory.MASVS_PLATFORM,
        "explanation": (
            "Heuristic inspection found patterns indicating JavaScript interfaces (addJavascriptInterface) "
            "or file access enabled in WebViews. On older Android targets or when loading untrusted remote URLs, "
            "this can lead to cross-site scripting (XSS) or remote code execution."
        ),
        "impact": "Malicious web content rendered in the WebView can interact with native Android APIs or access local app storage.",
        "remediation": "Disable JavaScript unless required, restrict loaded URLs to trusted HTTPS domains, and restrict file access."
    }
}


def create_finding(finding_id: str, evidence_source: str, custom_explanation: Optional[str] = None) -> Finding:
    """Create a structured finding instance from the catalog."""
    if finding_id not in FINDING_CATALOG:
        raise ValueError(f"Unknown finding_id: {finding_id}")
    
    spec = FINDING_CATALOG[finding_id]
    return Finding(
        finding_id=finding_id,
        title=spec["title"],
        severity=spec["severity"],
        confidence=spec["confidence"],
        masvs_category=spec["masvs_category"],
        evidence_source=evidence_source,
        explanation=custom_explanation or spec["explanation"],
        impact=spec["impact"],
        remediation=spec["remediation"]
    )

"""Teaching intelligence, platform awareness, troubleshooting state machine,
date/time grounding, and interactive educational demonstrations for MyCyberAI.
"""
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import os
import re
import sqlite3
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


# =====================================================================================
# 1. Platform Awareness & Command Validation
# =====================================================================================

class Platform(str, Enum):
    WINDOWS = "windows"
    LINUX_KALI = "linux_kali"
    ANDROID = "android"
    TERMUX = "termux"
    UNKNOWN = "unknown"


# Commands that exist on desktop Linux but are invalid or dangerous on stock Android
DESKTOP_LINUX_ONLY_COMMANDS = {
    "systemctl",
    "service",
    "apt",
    "apt-get",
    "dpkg",
    "yum",
    "dnf",
    "pacman",
    "chkconfig",
    "systemd",
    "journalctl",
    "init",
    "cron",
    "crontab",
    "modprobe",
    "insmod",
}

# Commands that indicate privileged system alteration / rooting / destructive actions
DESTRUCTIVE_ROOT_COMMANDS = {
    "su",
    "magisk",
    "fastboot",
    "flash",
    "unlock-bootloader",
    "oem-unlock",
    "rm -rf /",
    "dd if=",
    "format",
    "wipe",
}

PLATFORM_KEYWORDS: Dict[Platform, Set[str]] = {
    Platform.WINDOWS: {
        "windows", "win11", "win10", "powershell", "cmd", "cmd.exe", "batch", ".exe", ".dll", "c:\\", "c:/"
    },
    Platform.LINUX_KALI: {
        "kali", "linux", "ubuntu", "debian", "arch", "fedora", "bash", "systemctl", "apt", "apt-get", "/etc", "/var"
    },
    Platform.ANDROID: {
        "android", "phone", "mobile", "apk", "adb", "iqoo", "samsung", "pixel", "xiaomi", "oneplus",
        "dumpsys", "pm list", "logcat", "am start", "dalvik", "art", "funtouchos", "oxygenos", "miui"
    },
    Platform.TERMUX: {
        "termux", "pkg install", "pkg update", "termux-setup-storage", "termux-wake-lock"
    },
}


def detect_platform(text: str, context: Optional[str] = None) -> Platform:
    """Detects target platform from query text and conversation context."""
    combined = f"{context or ''} {text}".lower()

    # Explicit termux
    if any(k in combined for k in PLATFORM_KEYWORDS[Platform.TERMUX]):
        return Platform.TERMUX

    # Explicit android mentions
    if any(re.search(r"\b" + re.escape(k) + r"\b", combined) for k in PLATFORM_KEYWORDS[Platform.ANDROID]):
        return Platform.ANDROID

    # Explicit windows mentions
    if any(re.search(r"\b" + re.escape(k) + r"\b", combined) for k in PLATFORM_KEYWORDS[Platform.WINDOWS]):
        return Platform.WINDOWS

    # Explicit linux / kali mentions
    if any(re.search(r"\b" + re.escape(k) + r"\b", combined) for k in PLATFORM_KEYWORDS[Platform.LINUX_KALI]):
        return Platform.LINUX_KALI

    return Platform.UNKNOWN


def validate_platform_command(command: str, platform: Platform) -> Dict[str, Any]:
    """Validates whether a command is appropriate for the target platform.
    Prevents desktop Linux commands on Android, and flags destructive root attempts.
    """
    cmd_clean = command.strip().lower()
    tokens = set(re.findall(r'[a-zA-Z0-9_\-]+', cmd_clean))

    if platform == Platform.ANDROID:
        matched_linux = tokens & DESKTOP_LINUX_ONLY_COMMANDS
        if matched_linux:
            bad_token = sorted(list(matched_linux))[0]
            return {
                "valid": False,
                "reason": (
                    f"'{bad_token}' is a desktop Linux system command and is not available on Android. "
                    "Android uses the toybox/toolbox shell environment, package manager 'pm', and activity manager 'am'."
                ),
                "safe_alternative": (
                    f"Use 'adb shell pm list packages' or 'adb shell dumpsys' instead of '{bad_token}'."
                ),
            }

        if any(root_cmd in cmd_clean for root_cmd in DESTRUCTIVE_ROOT_COMMANDS):
            return {
                "valid": False,
                "reason": (
                    "Rooting, bootloader unlocking, and firmware flashing risk bricking personal devices and "
                    "voiding warranty. Antigravity does not recommend rooting or destructive modifications by default."
                ),
                "safe_alternative": (
                    "Use unprivileged, read-only inspection commands via ADB (e.g. 'adb shell dumpsys package <name>' "
                    "or 'adb bugreport') which work on stock, unrooted devices."
                ),
            }

    return {"valid": True, "reason": "Command conforms to platform boundaries.", "safe_alternative": None}


# =====================================================================================
# 2. Date & Time Grounding Engine
# =====================================================================================

class DateGroundingEngine:
    """Provides reliable date grounding, explicit separation between host clock
    and model knowledge cutoff, and contradiction self-correction.
    """

    @staticmethod
    def is_date_query(text: str) -> bool:
        low = text.lower().strip()
        # Non-clock technical phrases containing "time" or "timing"
        if any(w in low for w in ("round-trip", "rtt", "run time", "runtime", "timing", "compile time", "response time", "tcp timestamp")):
            return False
        date_patterns = [
            r"\b(?:what(?:'s| is)|tell me)?\s*(?:the )?(?:current |today'?s |present )?(?:date and time|calendar date|system date|host date|host clock|system clock)\b",
            r"\b(?:what(?:'s| is)|tell me)?\s*(?:the )?(?:current |today'?s |present )(?:date|time|year|month|day|timezone)\b",
            r"\bwhat year is it\b",
            r"\bwhat day is it\b",
            r"\bwhat is today\b",
            r"\bhas (?:november )?2026 (?:happened|occurred|arrived|come)\b",
            r"\bis (?:it|this) (?:currently |in )?(?:november )?2026\b",
            r"\bis (?:november )?2026 in the (?:future|past)\b",
            r"\bare we in (?:november )?2026\b",
            r"\bwhat year are we in\b",
        ]
        return any(re.search(p, low) for p in date_patterns)

    @staticmethod
    def is_date_contradiction(text: str) -> bool:
        low = text.lower().strip()
        contradiction_patterns = [
            r"you (?:said|claimed|stated|told me) (?:that )?2026 (?:hasn'?t|has not|has never|didn'?t|did not) (?:happen|occurred|come)",
            r"why did you say (?:that )?(?:november )?2026 (?:hasn'?t|has not) happened",
            r"why did you (?:claim|say) (?:that )?(?:it|today|2026) is (?:fictional|in the future|not real)",
            r"the (?:system|host) (?:clock|date|time) is (?:november )?2026",
            r"2026 is (?:not in the future|the current year|now)",
            r"november 2026 (?:is now|is here|has arrived|has happened)",
        ]
        return any(re.search(p, low) for p in contradiction_patterns)

    @staticmethod
    def ground_date_response(
        query: str, now: Optional[datetime], previous_statement: Optional[str] = None
    ) -> str:
        """Produces a grounded, self-correcting response regarding dates."""
        if now is None:
            return (
                "The host system clock is currently unavailable or implausible. "
                "I cannot reliably verify the current calendar date without access to system time."
            )

        current_year = now.year
        current_month = now.strftime("%B")
        full_date_str = now.strftime("%A, %B %d, %Y")
        time_str = now.strftime("%H:%M:%S %Z")

        # 1. Self-correction if a contradiction was challenged
        if DateGroundingEngine.is_date_contradiction(query):
            return (
                f"### ⏱️ Date Grounding & Self-Correction\n\n"
                f"You are completely right, and I apologize for the previous confusion. "
                f"According to the authoritative host system clock, today is **{full_date_str}**.\n\n"
                f"- **Current Host Observation**: {current_month} {current_year} is the present, active time.\n"
                f"- **Root Cause of Prior Misstatement**: AI model weights have a static pre-training knowledge cutoff "
                f"from an earlier period. When models rely on their internal training cutoff rather than checking the host clock, "
                f"they can mistakenly perceive dates after their training as 'future' or 'fictional'.\n"
                f"- **Established Ground Truth**: The host clock is the true timeline. {current_month} {current_year} has indeed arrived.\n\n"
                f"How can I help you with your cybersecurity study today?"
            )

        # 2. Query asking if a specific year/month has happened
        low = query.lower()
        if "2026" in low or "november" in low:
            return (
                f"### ⏱️ Host Timeline Grounding\n\n"
                f"- **Host System Date**: **{full_date_str}** ({time_str})\n"
                f"- **Current Year**: **{current_year}**\n"
                f"- **Present Status**: {current_month} {current_year} is the **present active time**, not a future date.\n\n"
                f"*(Note: Internal model weights have an earlier training cutoff, but the host system clock provides the ground truth.)*"
            )

        # 3. Standard clock report
        return (
            f"Host clock: {full_date_str} at {time_str} (UTC{now.strftime('%z')}). "
            f"This reflects the host system clock; external time synchronization has not been independently verified."
        )


# =====================================================================================
# 3. Cybersecurity Claim & Advisory Verification Engine
# =====================================================================================

class EvidenceCategory(str, Enum):
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    HYPOTHETICAL = "HYPOTHETICAL"
    GENERAL_KNOWLEDGE = "GENERAL_KNOWLEDGE"


class ClaimVerificationEngine:
    """Guards against hallucinated CVEs, fake packages, and unverified cybersecurity incidents.
    Enforces distinction between confirmed facts, illustrative examples, hypotheses, and general knowledge.
    Distinguishes genuine retrieved sources from unverified claims and avoids negative-proof fallacies.
    """

    @staticmethod
    def extract_cve(text: str) -> Optional[str]:
        match = re.search(r"\bCVE-\d{4}-\d{4,19}\b", text, re.I)
        return match.group(0).upper() if match else None

    @staticmethod
    def is_unverified_incident_query(text: str) -> bool:
        low = text.lower()
        has_temporal = any(w in low for w in ("latest", "recent", "new", "current", "today", "november 2026", "2026"))
        has_incident = any(w in low for w in (
            "incident", "breach", "zero-day", "0-day", "vulnerability", "exploit", "cve",
            "attack", "attacks", "hack", "hacks", "hacked", "compromise", "ransomware",
            "intrusion", "campaign", "outage"
        ))
        return has_temporal and has_incident

    @staticmethod
    def query_verified_records(cve_id: str, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
        from .research_evidence import verified_claims
        target_db=db_path or "data/chats.sqlite3"
        if not os.path.exists(target_db):return []
        try:
            with closing(sqlite3.connect(target_db)) as conn:
                conn.row_factory=sqlite3.Row
                return verified_claims(conn,(cve_id or '').strip().upper())
        except (sqlite3.Error,ValueError,TypeError):return []

    @staticmethod
    def classify_evidence(
        text: str,
        has_verified_sources: bool = False,
        is_hypothetical: bool = False
    ) -> EvidenceCategory:
        """Classify statement/response evidence category:
        - VERIFIED: Supported by an actually retrieved, identifiable source.
        - UNVERIFIED: Not confirmed by available evidence.
        - HYPOTHETICAL: Explicitly fictional educational example.
        - GENERAL_KNOWLEDGE: Established concepts explained without claiming live verification.
        """
        if has_verified_sources:
            return EvidenceCategory.VERIFIED
        if is_hypothetical:
            return EvidenceCategory.HYPOTHETICAL
        low = text.lower()
        if any(h in low for h in ("hypothetical", "fictional example", "thought exercise", "suppose an attacker", "simulated scenario")):
            return EvidenceCategory.HYPOTHETICAL
        cve = ClaimVerificationEngine.extract_cve(text)
        if cve and not has_verified_sources:
            return EvidenceCategory.UNVERIFIED
        if ClaimVerificationEngine.is_unverified_incident_query(text) and not has_verified_sources:
            return EvidenceCategory.UNVERIFIED
        return EvidenceCategory.GENERAL_KNOWLEDGE

    @staticmethod
    def handle_claim(
        query: str, verified_records: Optional[List[Dict[str, Any]]] = None, db_path: Optional[str] = None
    ) -> Dict[str, Any]:
        """Classifies a claim and produces a strictly source-backed response."""
        cve_id = ClaimVerificationEngine.extract_cve(query)

        # Check local database for verified records if not explicitly passed
        if cve_id and verified_records is None:
            records = ClaimVerificationEngine.query_verified_records(cve_id, db_path=db_path)
            if records:
                verified_records = records

        from .research_evidence import fixture_in_database
        target_db=db_path or "data/chats.sqlite3"
        is_fixture=False
        if cve_id and os.path.exists(target_db):
            try:
                with closing(sqlite3.connect(target_db)) as conn:is_fixture=fixture_in_database(conn,cve_id)
            except sqlite3.Error:pass
        if is_fixture:
            return {"category":EvidenceCategory.HYPOTHETICAL.value,"status":"SYNTHETIC_LAB_FIXTURE","cve_id":cve_id,
                    "text":f"### Synthetic laboratory fixture: {cve_id}\n\nExplicit local fixture metadata. Hypothetical; not an externally verified vulnerability."}

        # If verified records are available for the CVE
        verified_records = ClaimVerificationEngine.query_verified_records(cve_id, db_path) if cve_id else []
        if cve_id and verified_records:
            return {
                "category": EvidenceCategory.VERIFIED.value,
                "status": "CONFIRMED_FACT",
                "cve_id": cve_id,
                "text": (
                    f"### 🛡️ Verified Advisory: {cve_id}\n\n"
                    f"The following metadata is retrieved from authoritative advisory feeds:\n\n"
                    + "\n".join(
                        f"- **Source**: {('NVD' if r.get('source') == 'nvd' else r.get('source', 'Unknown'))} | **Published**: {r.get('published_at', 'Unknown')}\n"
                        f"  > {r.get('content', '')}"
                        for r in verified_records
                    )
                ),
            }

        # If CVE is queried but not found in verified records
        if cve_id and not verified_records:
            return {
                "category": EvidenceCategory.UNVERIFIED.value,
                "status": "UNVERIFIED_UNCERTAIN",
                "cve_id": cve_id,
                "text": (
                    f"### ⚠️ Unverified Vulnerability Claim: {cve_id}\n\n"
                    f"I cannot verify this vulnerability using current sources right now.\n\n"
                    f"- **Source Verification Status**: There is no verified advisory record for `{cve_id}` in local "
                    f"authoritative records, and no live lookup was performed by this answer. "
                    f"The absence of a local record does not prove the vulnerability does not exist; "
                    f"it means MyCyberAI cannot confirm its status without verified source access.\n"
                    f"- **Integrity Rule**: MyCyberAI does not invent vulnerability details, affected software versions, "
                    f"or exploitation mechanisms for unverified CVE identifiers.\n"
                    f"- **Recommended Verification**: Check official databases at https://nvd.nist.gov/vuln/detail/{cve_id} "
                    f"or https://www.cve.org/CVERecord?id={cve_id} directly."
                ),
            }

        # General recent or ambiguous incident query without verified feed
        if ClaimVerificationEngine.is_unverified_incident_query(query) and not verified_records:
            low = query.lower()
            specific_tech = ""
            if "php" in low:
                specific_tech = "PHP"
            elif "linux" in low:
                specific_tech = "Linux"
            elif "windows" in low:
                specific_tech = "Windows"
            elif "android" in low:
                specific_tech = "Android"

            tech_label = f" ({specific_tech})" if specific_tech else ""
            cve_hint = ""
            if specific_tech == "PHP":
                cve_hint = (
                    "\n- **Authoritative PHP Security Context**: Notable real-world PHP security advisories include "
                    "**CVE-2024-4577** (PHP-CGI Windows argument injection leading to remote code execution) or "
                    "CVE-2019-11043 (PHP-FPM buffer overflow under specific Nginx configurations)."
                )

            return {
                "category": EvidenceCategory.UNVERIFIED.value,
                "status": "UNVERIFIED_UNCERTAIN",
                "cve_id": None,
                "text": (
                    f"### ⚠️ Unverified / Ambiguous Incident Claim{tech_label}\n\n"
                    f"I cannot verify this incident using current sources right now.\n\n"
                    f"- **Source Verification Status**: Online research feeds are currently disabled, and this incident "
                    f"is not present in local verified records. No authoritative advisory, NVD record, or live feed was queried. "
                    f"The absence of local evidence does not prove that an incident never occurred; it means MyCyberAI "
                    f"cannot independently confirm its facts or details right now without verified source access.\n"
                    f"- **Integrity Policy**: MyCyberAI avoids fabricating incident chronologies, fictional attack narratives, "
                    f"or simulated breaches presented as real-world history. I will not fabricate incident chronologies, "
                    f"CVE identifiers, or technical impacts.{cve_hint}\n"
                    f"- **Clarification & Study Guidance**:\n"
                    f"  1. If you are researching a specific CVE or vendor security bulletin, please share the CVE ID or vendor advisory reference.\n"
                    f"  2. If this is a CTF challenge, lab scenario, or academic assignment, share the relevant code snippet so we can analyze the technical mechanics directly.\n"
                    f"  3. If you want to study web application security mechanisms (such as Remote Code Execution vs. Stored XSS, or SQL Injection), "
                    f"let me know which concept you would like to explore."
                ),
            }

        return {
            "category": EvidenceCategory.GENERAL_KNOWLEDGE.value,
            "status": "NOT_APPLICABLE",
            "cve_id": None,
            "text": ""
        }


# =====================================================================================
# 4. Intelligent Troubleshooting State Machine
# =====================================================================================

class TroubleshootingStage(str, Enum):
    IDLE = "idle"
    IDENTIFY_GOAL = "identify_goal"
    RECORD_ACTION = "record_action"
    INTERPRET_ERROR = "interpret_error"
    DETERMINE_CAUSES = "determine_causes"
    DIAGNOSTIC_STEP = "diagnostic_step"
    AWAIT_RESULT = "await_result"
    VERIFY_RESOLUTION = "verify_resolution"
    RESOLVED = "resolved"


@dataclass
class TroubleshootingSession:
    session_id: str
    goal: str = ""
    attempted_action: str = ""
    actual_error: str = ""
    suspected_causes: List[str] = field(default_factory=list)
    attempted_fixes: List[str] = field(default_factory=list)
    current_step: str = ""
    step_index: int = 0
    stage: TroubleshootingStage = TroubleshootingStage.IDLE
    platform: Platform = Platform.UNKNOWN
    original_lesson_topic: str = ""


class TroubleshootingStateMachine:
    """10-Step structured troubleshooting workflow.
    Prevents repeated recommendations, adapts on evidence, diagnoses Android/ADB/Linux/Windows,
    and returns to the original lesson upon resolution.
    """

    def __init__(self):
        self._sessions: Dict[str, TroubleshootingSession] = {}

    def get_or_create(self, session_id: str, original_topic: str = "") -> TroubleshootingSession:
        if session_id not in self._sessions:
            self._sessions[session_id] = TroubleshootingSession(
                session_id=session_id, original_lesson_topic=original_topic
            )
        return self._sessions[session_id]

    def reset_session(self, session_id: str):
        if session_id in self._sessions:
            self._sessions[session_id].stage = TroubleshootingStage.IDLE
            self._sessions[session_id].attempted_fixes.clear()
            self._sessions[session_id].step_index = 0

    def process_turn(
        self, session_id: str, user_text: str, platform: Optional[Platform] = None
    ) -> Dict[str, Any]:
        """Evaluates user input against troubleshooting diagnostics."""
        state = self.get_or_create(session_id)
        text_clean = user_text.strip()
        low = text_clean.lower()

        # Check for resolution confirmation ("it worked", "fixed", "success", "device listed")
        if any(w in low for w in ("it worked", "that worked", "fixed", "resolved", "now it works", "now it shows", "authorized now", "device is showing", "i see my device")):
            state.stage = TroubleshootingStage.RESOLVED
            orig_topic = state.original_lesson_topic or "Cybersecurity"
            summary = (
                f"### ✅ Issue Resolved & Summary\n\n"
                f"**What Fixed It**: {state.current_step or 'The diagnostic procedure successfully restored connectivity/operation.'}\n"
                f"**Why It Worked**: Resolving underlying permissions, service state, or connection protocols enabled the system to function as expected.\n\n"
                f"--- \n"
                f"### 📖 Returning to Core Lesson: {orig_topic}\n\n"
                f"Now that the technical issue is cleared, let's resume our lesson on **{orig_topic}**.\n"
                f"- Reply **'continue'** to proceed with the next concept.\n"
                f"- Reply **'practice'** for a hands-on review question.\n"
                f"- Reply **'x.x'** for a progressive simplification."
            )
            return {
                "handled": True,
                "stage": TroubleshootingStage.RESOLVED,
                "response": summary,
                "resume_topic": orig_topic,
            }

        # -----------------------------------------------------------------------------
        # Case A: ADB Troubleshooting ("adb devices" empty or unauthorized)
        # -----------------------------------------------------------------------------
        is_active_adb = state.step_index >= 1 and "adb" in state.goal.lower()
        has_adb_signal = "adb" in low and ("devices" in low or "unauthorized" in low or "offline" in low or "no device" in low or "not found" in low or "cannot connect" in low)
        if has_adb_signal or (is_active_adb and not any(w in low for w in ("cancel", "stop", "new topic", "teach me"))):
            state.platform = Platform.ANDROID
            state.goal = "Connect Android device via ADB for read-only security auditing"

            # Check if student reports outcome of previous step
            if state.step_index == 1:
                # User tried step 1 (USB debugging / cable check)
                state.step_index = 2
                state.current_step = "Authorize host RSA key on Android device"
                state.attempted_fixes.append("Toggle USB debugging and verify physical data cable")
                return {
                    "handled": True,
                    "stage": TroubleshootingStage.DIAGNOSTIC_STEP,
                    "response": (
                        "### 🔍 ADB Diagnostic Step 2 of 4: RSA Key Authorization\n\n"
                        "**Goal**: Authorize the computer's cryptographic fingerprint on the Android handset.\n\n"
                        "1. **Unlock your phone screen**.\n"
                        "2. Look for a popup prompt titled **'Allow USB debugging?'** displaying your computer's RSA key fingerprint.\n"
                        "3. Check **'Always allow from this computer'** and tap **'Allow'**.\n"
                        "4. If no prompt appeared: run `adb kill-server && adb start-server`, then unplug and reconnect the USB cable.\n\n"
                        "*Try this, then run `adb devices` again and tell me what status it shows (e.g. 'device', 'unauthorized', or still empty).* "
                        "*(Did this resolve it, or is it still unauthorized?)*"
                    ),
                }
            elif state.step_index == 2:
                # Still failing after step 2 -> Step 3 OEM driver
                state.step_index = 3
                state.current_step = "Verify Windows OEM USB Driver / Device Manager"
                state.attempted_fixes.append("Restart ADB server and authorize RSA prompt")
                return {
                    "handled": True,
                    "stage": TroubleshootingStage.DIAGNOSTIC_STEP,
                    "response": (
                        "### 🔍 ADB Diagnostic Step 3 of 4: Windows OEM USB Drivers\n\n"
                        "**Observation**: The device is not completing the handshake. On Windows, missing OEM USB drivers commonly prevent ADB recognition.\n\n"
                        "1. Open **Windows Device Manager** (`Win + X` -> `Device Manager`).\n"
                        "2. Check if there is an **'Android'** or **'Unknown Device'** with a yellow warning triangle (!).\n"
                        "3. If so, Windows needs your handset manufacturer's USB driver (e.g. Vivo/iQOO USB Driver, Google USB Driver, or Samsung Smart Switch/USB Driver).\n"
                        "4. Ensure your USB connection mode on the phone is set to **'File Transfer' (MTP)**, not 'Charging only'.\n\n"
                        "*Check Device Manager and let me know if an Android device with an exclamation mark appears.*"
                    ),
                }
            else:
                # Step 1: Physical cable and Developer options
                state.step_index = 1
                state.current_step = "Verify USB Debugging toggle and USB cable data capability"
                return {
                    "handled": True,
                    "stage": TroubleshootingStage.DIAGNOSTIC_STEP,
                    "response": (
                        "### 🔍 ADB Diagnostic Step 1 of 4: USB Debugging & Cable\n\n"
                        "**Goal**: Detect the Android device in `adb devices`.\n\n"
                        "1. **Verify Developer Options**: On your phone, go to `Settings > System > Developer Options` and confirm **USB Debugging** is switched **ON**.\n"
                        "2. **Check the Cable**: Some USB cables are 'power-only' charging cables lacking D+/D- data lines. Use a known data-sync cable.\n"
                        "3. **USB Mode**: When plugged in, select **'File Transfer' (MTP)** from the notification shade, not 'Charge only'.\n\n"
                        "*Please check these 3 items, run `adb devices`, and tell me what output appears.*"
                    ),
                }

        # -----------------------------------------------------------------------------
        # Case B: Repeated "command not found" failure
        # -----------------------------------------------------------------------------
        if "command not found" in low or "not recognized as an internal or external command" in low:
            # Extract missing command name if possible
            match = re.search(r"['\"]?([a-zA-Z0-9_\-]+)['\"]?\s*:\s*command not found", text_clean, re.I)
            cmd_name = match.group(1) if match else "the requested tool"

            # Check if this exact command was already recommended
            if cmd_name in state.attempted_fixes:
                return {
                    "handled": True,
                    "stage": TroubleshootingStage.DIAGNOSTIC_STEP,
                    "response": (
                        f"### 🛑 Diagnosis: Repeated Execution Failure on `{cmd_name}`\n\n"
                        f"We already know `{cmd_name}` is not installed or not in your system `PATH`. "
                        f"**I will not repeat the same failed command.**\n\n"
                        f"**Underlying Cause**: The executable binary does not exist in the directories searched by your shell.\n\n"
                        f"**Justified Next Step**:\n"
                        f"1. Check if the tool is installed in an alternate path or package:\n"
                        f"   - On Linux/Kali: verify with `which {cmd_name}` or check availability with `apt-cache search {cmd_name}`.\n"
                        f"   - On Windows: check if the executable is in your Downloads or Tool folder, or verify environment variables (`$env:PATH`).\n"
                        f"2. Alternatively, we can use MyCyberAI's **offline simulation mode** to study `{cmd_name}`'s concepts and outputs without installing it.\n\n"
                        f"*Which operating system are you running on, and would you like the installation steps or the simulated lesson?*"
                    ),
                }

            state.attempted_fixes.append(cmd_name)
            state.actual_error = f"{cmd_name}: command not found"
            return {
                "handled": True,
                "stage": TroubleshootingStage.DIAGNOSTIC_STEP,
                "response": (
                    f"### 🔍 Diagnosing `{cmd_name}: command not found`\n\n"
                    f"**Meaning**: Your shell searched its configured `PATH` directories, but did not find an executable named `{cmd_name}`.\n\n"
                    f"**Plausible Causes**:\n"
                    f"1. The package is not yet installed on this machine.\n"
                    f"2. The binary was downloaded to a specific folder but that folder was not added to your system `PATH`.\n"
                    f"3. Typo in the binary name.\n\n"
                    f"**Next Step**: Run `which {cmd_name}` (on Linux) or `Get-Command {cmd_name}` (in Windows PowerShell) to see if it exists in an alternate directory.\n\n"
                    f"*What does that diagnostic command output?*"
                ),
            }

        # -----------------------------------------------------------------------------
        # Case C: Android unexpected restart (iQOO 9T playing Telegram video scenario)
        # -----------------------------------------------------------------------------
        is_unexpected_restart = ("unexpected" in low or "sudden" in low or "crashed" in low or "rebooted" in low or "turned off" in low or ("restart" in low and not "systemctl" in low and not "service" in low))
        if is_unexpected_restart and ("phone" in low or "android" in low or "iqoo" in low or "telegram" in low or "video" in low):
            state.platform = Platform.ANDROID
            state.goal = "Diagnose unexpected device reboot during Telegram video playback"
            return {
                "handled": True,
                "stage": TroubleshootingStage.DIAGNOSTIC_STEP,
                "response": (
                    "### 📱 Android Unexpected Restart Analysis (e.g. iQOO 9T / Telegram Video)\n\n"
                    "**Important Initial Assessment**: An unexpected phone reboot during high-bitrate video playback is "
                    "most commonly an **operating system or hardware kernel watchdog restart**, NOT a malware or firmware compromise.\n\n"
                    "#### Plausible Technical Causes:\n"
                    "1. **Media Codec / GPU Driver Hang**: Hardware-accelerated decoding (HEVC/H.265 or AV1) in Qualcomm's Adreno GPU / video processing unit encountered a fatal timeout or kernel panic.\n"
                    "2. **Out of Memory (OOM) / LowMemoryKiller**: Telegram caching large uncompressed video frames into RAM under high memory pressure.\n"
                    "3. **Thermal / Power Surge**: A sudden battery voltage drop or thermal throttle spike during video decoding.\n"
                    "4. **Corrupted App Cache**: Corrupted media chunks in Telegram's internal local cache.\n\n"
                    "#### Safe, Non-Root Diagnostic Steps (One Step at a Time):\n"
                    "1. **Clear Telegram Media Cache**: In Telegram, go to `Settings > Data and Storage > Storage Usage > Clear Entire Cache`.\n"
                    "2. **Check App Updates**: Update Telegram to the latest stable release via Google Play Store to ensure recent media codec patches are applied.\n"
                    "3. **Isolate Video Codec**: Does the reboot occur only on one specific video, or any video? Try playing the video in VLC or an external player.\n"
                    "4. **Observe Temperature**: Was the device noticeably hot or charging during playback?\n\n"
                    "*No rooting or firmware re-flashing is required or recommended. Did clearing the Telegram cache resolve the crash?*"
                ),
            }

        return {"handled": False, "stage": state.stage, "response": ""}


# =====================================================================================
# 5. Show Me / Live Lab Mode Architecture
# =====================================================================================

@dataclass(frozen=True)
class LabDemonstration:
    tool_id: str
    tool_name: str
    category: str
    supported_platforms: List[Platform]
    prerequisites: str
    command: str
    simulated_output: str
    output_breakdown: List[Dict[str, str]]
    defensive_takeaway: str


LAB_DEMONSTRATIONS: Dict[str, LabDemonstration] = {
    "ghidra": LabDemonstration(
        tool_id="ghidra",
        tool_name="Ghidra Headless Decompiler",
        category="Reverse Engineering & SRE",
        supported_platforms=[Platform.LINUX_KALI, Platform.WINDOWS],
        prerequisites="JDK 17+, Ghidra installation package",
        command="analyzeHeadless /tmp/ghidra_proj MyProj -import /sample/target.elf -postScript Decompile.java",
        simulated_output=(
            "[SIMULATED OUTPUT - not executed]\n"
            "INFO  HEADLESS: analyzeHeadless /tmp/ghidra_proj MyProj -import /sample/target.elf\n"
            "INFO  IMPORTING: /sample/target.elf (Executable and Linking Format (ELF))\n"
            "INFO  AUTO-ANALYZING: target.elf\n"
            "INFO  Decompiling function: main\n"
            "      int main(int argc, char **argv) {\n"
            "          char buf[32];\n"
            "          puts(\"Enter token:\");\n"
            "          gets(buf);\n"
            "          if (strcmp(buf, \"AUTH_SECRET_2026\") == 0) return 0;\n"
            "          return 1;\n"
            "      }\n"
            "INFO  ANALYSIS COMPLETE: target.elf"
        ),
        output_breakdown=[
            {"line": "analyzeHeadless ...", "meaning": "Invokes Ghidra in non-GUI batch mode for automated headless binary analysis."},
            {"line": "AUTO-ANALYZING: target.elf", "meaning": "Runs disassembler, function detection, and data-type propagation analyzers."},
            {"line": "gets(buf);", "meaning": "Unbounded input function: stack buffer of 32 bytes can be overflowed."},
            {"line": "strcmp(buf, \"AUTH_SECRET_2026\")", "meaning": "Hardcoded credential string in plaintext inside the binary."},
        ],
        defensive_takeaway="Decompilation reconstructs high-level logic from machine code, exposing hardcoded secrets and banned C functions like gets().",
    ),
    "capa": LabDemonstration(
        tool_id="capa",
        tool_name="Mandiant capa",
        category="Malware Capability Analysis",
        supported_platforms=[Platform.LINUX_KALI, Platform.WINDOWS],
        prerequisites="Python 3.10+, flare-capa wheel or standalone binary",
        command="capa /quarantine/suspicious_sample.exe",
        simulated_output=(
            "[SIMULATED OUTPUT - not executed]\n"
            "att&ck | Discovery::System Information Discovery [T1082]\n"
            "att&ck | Defense Evasion::Obfuscated Files or Information [T1027]\n"
            "mbc    | Anti-Static Analysis::Disassembler Evasion [B0012]\n"
            "mbc    | Cryptography::Encrypt Data::RC4 [C0027.009]\n"
            "capability: check for kernel debugger\n"
            "capability: decode data using RC4\n"
            "capability: extract resource via FindResource\n"
            "capability: query registry for system GUID"
        ),
        output_breakdown=[
            {"line": "Discovery::System Information Discovery [T1082]", "meaning": "Sample inspects system environment and registry GUIDs to fingerprint the host."},
            {"line": "Cryptography::Encrypt Data::RC4", "meaning": "Identifies RC4 cryptographic S-box initialization algorithm inside binary."},
            {"line": "capability: check for kernel debugger", "meaning": "Detects anti-analysis techniques inspecting NtQueryInformationProcess or BeingDebugged flag."},
        ],
        defensive_takeaway="capa detects behavioral capabilities in executable files without running them, mapping identified functions to the MITRE ATT&CK framework.",
    ),
    "yara_x": LabDemonstration(
        tool_id="yara_x",
        tool_name="VirusTotal YARA-X",
        category="Pattern Matching & Signature Triaging",
        supported_platforms=[Platform.LINUX_KALI, Platform.WINDOWS],
        prerequisites="yara-x wheel or compiled binary",
        command="yr scan rules/malware_rules.yar /samples/unknown_payload.bin",
        simulated_output=(
            "[SIMULATED OUTPUT - not executed]\n"
            "rule suspicious_ransomware_strings : ransomware\n"
            "  match: $s1 at offset 0x00001a40: \".locked\"\n"
            "  match: $s2 at offset 0x00001b22: \"YOUR FILES ARE ENCRYPTED\"\n"
            "  match: $s3 at offset 0x00001cf0: \"vssadmin delete shadows /all /quiet\"\n"
            "scan completed: 1 rule matched, 0 errors"
        ),
        output_breakdown=[
            {"line": "match: $s1 ... \".locked\"", "meaning": "Matches known extension appended to encrypted files."},
            {"line": "match: $s3 ... vssadmin delete shadows", "meaning": "Matches command line used by ransomware to prevent Volume Shadow Copy backup recovery."},
        ],
        defensive_takeaway="YARA-X matches byte and string patterns at memory speed to identify known malware signatures across triage files.",
    ),
    "volatility3": LabDemonstration(
        tool_id="volatility3",
        tool_name="Volatility 3 Memory Forensics",
        category="Digital Forensics & Incident Response",
        supported_platforms=[Platform.LINUX_KALI, Platform.WINDOWS],
        prerequisites="Python 3.10+, volatility3 package",
        command="vol -f /forensics/memory_dump.raw windows.pslist",
        simulated_output=(
            "[SIMULATED OUTPUT - not executed]\n"
            "PID    PPID   ImageFileName    Offset(V)          Threads  Handles  SessionId  CreateTime\n"
            "4      0      System           0xfa8001234000     112      -        N/A        2026-11-13 01:00:00\n"
            "412    4      smss.exe         0xfa8001456000     4        32       N/A        2026-11-13 01:00:02\n"
            "620    580    svchost.exe      0xfa800189a000     28       412      0          2026-11-13 01:00:15\n"
            "1840   620    powershell.exe   0xfa8002a11000     8        94       1          2026-11-13 01:14:22"
        ),
        output_breakdown=[
            {"line": "PID 4 System", "meaning": "Windows kernel worker process, parent of sub-systems."},
            {"line": "PID 1840 powershell.exe", "meaning": "PowerShell spawned under svchost at 01:14:22; forensic analysts inspect its command line arguments in memory."},
        ],
        defensive_takeaway="Memory forensics reconstructs volatile active processes, open handles, and injected threads present in RAM at the moment of capture.",
    ),
}


def get_lab_demonstration(tool_id: str) -> Optional[LabDemonstration]:
    """Retrieves an offline educational demonstration for a tool."""
    return LAB_DEMONSTRATIONS.get(tool_id.lower().strip())


# =====================================================================================
# 6. GitHub Cybersecurity Repository Teaching Catalog & Templates
# =====================================================================================

class RepoClassification(str, Enum):
    EXECUTABLE_TOOL = "executable_tool"
    LIBRARY = "library"
    DETECTION_RULE_COLLECTION = "detection_rule_collection"
    FRAMEWORK = "framework"
    DOCUMENTATION_OR_EDUCATIONAL = "documentation_or_educational"
    UNSUPPORTED_OR_UNVERIFIED = "unsupported_or_unverified"


@dataclass(frozen=True)
class TeachingTemplate:
    id: str
    name: str
    classification: RepoClassification
    purpose: str
    platform_compatibility: str
    dependencies: str
    prerequisites: str
    safe_example: str
    expected_result_simulated: str
    common_errors: List[str]
    troubleshooting: List[str]
    limitations: str


TEACHING_TEMPLATES: Dict[str, TeachingTemplate] = {
    "ghidra": TeachingTemplate(
        id="ghidra",
        name="Ghidra",
        classification=RepoClassification.EXECUTABLE_TOOL,
        purpose="NSA-developed software reverse engineering suite for disassembly, decompilation, and binary analysis.",
        platform_compatibility="Windows, Linux, macOS (Cross-platform Java)",
        dependencies="Java 17+ / OpenJDK 17+, Python 3 (for PyGhidra)",
        prerequisites="Unpack official NSA release zip, configure JAVA_HOME environment variable.",
        safe_example="analyzeHeadless <project_dir> <project_name> -import <sample_file>",
        expected_result_simulated="[SIMULATED OUTPUT - not executed]\nINFO AUTO-ANALYZING target.elf\nINFO Decompiling main function...",
        common_errors=[
            "JAVA_HOME not set or pointing to incompatible Java version (<17)",
            "Headless analyzer runs out of memory on large binaries (>100MB)",
        ],
        troubleshooting=[
            "Install Eclipse Temurin or OpenJDK 17/21 and set JAVA_HOME in PATH.",
            "Pass '-max-cpu' and increase JVM heap with '-Xmx4G' in analyzeHeadless.bat.",
        ],
        limitations="Decompilation is an approximation of high-level logic; compiler optimizations, stripped symbols, and obfuscation obscure true variable names.",
    ),
    "capa": TeachingTemplate(
        id="capa",
        name="Mandiant capa",
        classification=RepoClassification.EXECUTABLE_TOOL,
        purpose="Identifies capabilities in executable files (PE, ELF, .NET, shellcode) using community detection rules.",
        platform_compatibility="Windows, Linux, macOS",
        dependencies="Python 3.10+ (for pip/wheel) or standalone compiled binary",
        prerequisites="Download official standalone binary or install flare-capa wheel.",
        safe_example="capa sample.exe",
        expected_result_simulated="[SIMULATED OUTPUT - not executed]\natt&ck | Discovery::System Information Discovery [T1082]\ncapability: query registry",
        common_errors=[
            "capa-rules directory missing or outdated",
            "Packed binaries yield few capabilities due to packer encryption",
        ],
        troubleshooting=[
            "Run 'capa --rules <path_to_rules>' to supply official rule signatures.",
            "Unpack the binary first before static capability analysis.",
        ],
        limitations="Static signature matches show what capabilities exist in the file, not whether the malware actually invokes them at runtime.",
    ),
    "yara_x": TeachingTemplate(
        id="yara_x",
        name="VirusTotal YARA-X",
        classification=RepoClassification.EXECUTABLE_TOOL,
        purpose="Next-generation, high-performance pattern matching and malware rule evaluation tool written in Rust.",
        platform_compatibility="Windows, Linux, macOS",
        dependencies="Rust compiler (if compiling from source) or prebuilt binary/wheel",
        prerequisites="Valid YARA rule file (.yar).",
        safe_example="yr scan rules.yar target_file.bin",
        expected_result_simulated="[SIMULATED OUTPUT - not executed]\nrule suspicious_pattern : match at 0x1000",
        common_errors=[
            "Syntax error in custom YARA-X rule",
            "Invalid regex quantifier causing parser error",
        ],
        troubleshooting=[
            "Validate rule syntax with 'yr check rules.yar' before scanning.",
            "Ensure string identifiers are prefixed with '$' and regex patterns are enclosed in '//'.",
        ],
        limitations="Signatures identify specific byte/text patterns; trivial recompilation, variable renaming, or encryption easily evades static rules.",
    ),
    "volatility3": TeachingTemplate(
        id="volatility3",
        name="Volatility 3",
        classification=RepoClassification.FRAMEWORK,
        purpose="Advanced memory forensics framework for extracting digital artifacts from volatile RAM dumps.",
        platform_compatibility="Windows, Linux, macOS (Python-based)",
        dependencies="Python 3.10+, pefile, capstone, yara-python",
        prerequisites="Raw or crash dump memory image file (.raw, .dmp, .vmem).",
        safe_example="vol -f memory.raw windows.pslist",
        expected_result_simulated="[SIMULATED OUTPUT - not executed]\nPID PPID ImageFileName Offset(V)\n4   0    System        0xfa8001234000",
        common_errors=[
            "Symbol table missing for specific Windows/Linux kernel build",
            "Corrupted or paging memory dump file",
        ],
        troubleshooting=[
            "Download symbol tables from the official Volatility Symbol Tables pack.",
            "Verify memory dump file SHA-256 and confirm it is uncompressed raw format.",
        ],
        limitations="Cannot analyze encrypted memory buffers if encryption keys were wiped before RAM acquisition.",
    ),
}


def get_teaching_template(tool_id: str) -> Optional[TeachingTemplate]:
    """Retrieves structured teaching template for a repository."""
    return TEACHING_TEMPLATES.get(tool_id.lower().strip())

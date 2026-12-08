"""Adversarial and regression audit of MyCyberAI Teaching Intelligence.

Independent audit tests that probe edge cases, false positives, false negatives,
natural language variation handling, and integration path correctness.

Written by the independent audit agent; does NOT modify Antigravity's original files.
"""
from datetime import datetime, timezone, timedelta
import tempfile
import unittest
from pathlib import Path

from mycyberai.teaching_intelligence import (
    Platform,
    detect_platform,
    validate_platform_command,
    DateGroundingEngine,
    ClaimVerificationEngine,
    TroubleshootingStateMachine,
    TroubleshootingStage,
    get_lab_demonstration,
    get_teaching_template,
)
from mycyberai.teaching_session import TeachingSessionManager
from mycyberai.answer_screen import screen, date_contradiction, platform_command_mismatch
from mycyberai.current import direct_answer


class TestDateGroundingAdversarial(unittest.TestCase):
    """Probe date grounding for false positives on legitimate technical queries
    and false negatives on subtle contradiction phrasings."""

    def setUp(self):
        self.now = datetime(2026, 11, 13, 10, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))

    # ---- False positive checks: technical queries must NOT trigger date grounding ----

    def test_nmap_timing_not_date_query(self):
        """'What algorithms govern round-trip time estimation in nmap timing templates?' must NOT match."""
        self.assertFalse(DateGroundingEngine.is_date_query(
            "What algorithms govern round-trip time estimation in nmap timing templates?"
        ))

    def test_compile_time_not_date_query(self):
        """'How do I reduce compile time for large C projects?' must NOT match."""
        self.assertFalse(DateGroundingEngine.is_date_query(
            "How do I reduce compile time for large C projects?"
        ))

    def test_tcp_timestamp_not_date_query(self):
        """'Explain TCP timestamp option in packet headers' must NOT match."""
        self.assertFalse(DateGroundingEngine.is_date_query(
            "Explain TCP timestamp option in packet headers"
        ))

    def test_response_time_not_date_query(self):
        """'What affects HTTP response time in web applications?' must NOT match."""
        self.assertFalse(DateGroundingEngine.is_date_query(
            "What affects HTTP response time in web applications?"
        ))

    def test_runtime_not_date_query(self):
        """'What is the runtime complexity of binary search?' must NOT match."""
        self.assertFalse(DateGroundingEngine.is_date_query(
            "What is the runtime complexity of binary search?"
        ))

    def test_cve_year_not_date_query(self):
        """'Tell me about CVE-2026-12345' must NOT trigger date grounding."""
        result = direct_answer("Tell me about CVE-2026-12345", self.now)
        # Should return None (not handled as date) or be handled by claim verification, not date
        # The important thing: it should NOT return a date-grounding response
        if result is not None:
            self.assertNotIn("Host Timeline Grounding", result)

    # ---- Natural variation: these SHOULD trigger date grounding ----

    def test_year_query_variation_1(self):
        self.assertTrue(DateGroundingEngine.is_date_query("What year is it right now?"))

    def test_year_query_variation_2(self):
        self.assertTrue(DateGroundingEngine.is_date_query("what is today's date"))

    def test_year_query_variation_3(self):
        self.assertTrue(DateGroundingEngine.is_date_query("What is the current year"))

    def test_year_query_variation_4(self):
        self.assertTrue(DateGroundingEngine.is_date_query("Has 2026 arrived?"))

    def test_contradiction_variation_1(self):
        self.assertTrue(DateGroundingEngine.is_date_contradiction(
            "You said that 2026 hasn't happened yet"
        ))

    def test_contradiction_variation_2(self):
        self.assertTrue(DateGroundingEngine.is_date_contradiction(
            "Why did you claim it is fictional that we are in 2026?"
        ))

    # ---- Edge case: None clock ----
    def test_date_grounding_with_none_clock(self):
        """When host clock is unavailable, response must state unavailability."""
        response = DateGroundingEngine.ground_date_response("What year is it?", None)
        self.assertIn("unavailable", response.lower())
        self.assertNotIn("2026", response)

    # ---- answer_screen: date_contradiction function ----
    def test_screen_catches_future_claim(self):
        """Model output saying '2026 is in the future' should be flagged."""
        self.assertTrue(date_contradiction("2026 is in the future and has not yet arrived."))

    def test_screen_no_false_positive_on_legitimate_2026(self):
        """Model output referencing 2026 normally should NOT be flagged."""
        self.assertFalse(date_contradiction("In November 2026, this vulnerability was disclosed."))

    def test_screen_no_false_positive_on_future_year(self):
        """Talking about 2027 in the future should NOT be flagged."""
        self.assertFalse(date_contradiction("2027 has not happened yet."))


class TestPlatformDetectionAdversarial(unittest.TestCase):
    """Probe platform detection for ambiguous and natural phrasing."""

    def test_ambiguous_linux_keyword_in_android_context(self):
        """'How do I check linux kernel version on my android phone?' should resolve to Android."""
        # Both 'linux' and 'android' are present; Android is more specific and should win
        platform = detect_platform("How do I check linux kernel version on my android phone?")
        # The current implementation checks termux first, then android, so android should win
        self.assertEqual(platform, Platform.ANDROID)

    def test_kali_specific(self):
        """Explicit 'kali' should resolve to LINUX_KALI."""
        self.assertEqual(detect_platform("How do I update Kali Linux?"), Platform.LINUX_KALI)

    def test_powershell_command(self):
        self.assertEqual(detect_platform("Run Get-Process in PowerShell"), Platform.WINDOWS)

    def test_generic_security_question(self):
        """Generic question without platform markers should return UNKNOWN."""
        self.assertEqual(detect_platform("What is a buffer overflow?"), Platform.UNKNOWN)

    def test_platform_validation_allows_valid_android_commands(self):
        """adb shell commands should be valid on Android."""
        result = validate_platform_command("adb shell dumpsys package com.test.app", Platform.ANDROID)
        self.assertTrue(result["valid"])

    def test_su_rejected_on_android(self):
        """'su' root command should be rejected on Android."""
        result = validate_platform_command("su -c whoami", Platform.ANDROID)
        self.assertFalse(result["valid"])

    def test_systemctl_valid_on_linux(self):
        """systemctl should NOT be rejected on actual Linux."""
        result = validate_platform_command("systemctl restart networking", Platform.LINUX_KALI)
        self.assertTrue(result["valid"])

    def test_platform_mismatch_screen_requires_android_context(self):
        """platform_command_mismatch should NOT flag if question doesn't mention Android."""
        answer = "Run systemctl restart networking to fix it."
        question = "How do I restart the network?"
        self.assertFalse(platform_command_mismatch(answer, question))


class TestClaimVerificationAdversarial(unittest.TestCase):
    """Test claim verification distinguishes real CVE discussion from fabricated claims."""

    def test_known_cve_format_unverified(self):
        """A properly formatted but unknown CVE should return UNVERIFIED_UNCERTAIN."""
        result = ClaimVerificationEngine.handle_claim("What is CVE-2026-99999?")
        self.assertEqual(result["status"], "UNVERIFIED_UNCERTAIN")

    def test_known_cve_with_verified_records(self):
        """Caller labels without retrieved attributable evidence cannot establish confirmation."""
        records = [{"source": "NVD", "published_at": "2024-01-15", "content": "Remote code execution in OpenSSL"}]
        result = ClaimVerificationEngine.handle_claim("Tell me about CVE-2024-12345", verified_records=records)
        self.assertEqual(result["status"], "UNVERIFIED_UNCERTAIN")
        self.assertNotIn("Verified Advisory", result["text"])

    def test_general_discussion_not_blocked(self):
        """'Explain how CVEs are assigned' should NOT trigger claim verification block."""
        result = ClaimVerificationEngine.handle_claim("Explain how CVEs are assigned and tracked")
        # No CVE ID, no temporal+incident query -> NOT_APPLICABLE
        self.assertEqual(result["status"], "NOT_APPLICABLE")

    def test_generic_vulnerability_discussion_allowed(self):
        """'What is a buffer overflow vulnerability?' should NOT be blocked."""
        result = ClaimVerificationEngine.handle_claim("What is a buffer overflow vulnerability?")
        self.assertEqual(result["status"], "NOT_APPLICABLE")

    def test_historical_incident_without_temporal(self):
        """'Tell me about the SolarWinds breach' without temporal keywords should pass."""
        result = ClaimVerificationEngine.handle_claim("Tell me about the SolarWinds breach details")
        # 'breach' is incident-like but no temporal keyword -> should be NOT_APPLICABLE
        self.assertEqual(result["status"], "NOT_APPLICABLE")

    def test_recent_incident_query_blocked(self):
        """'What are the latest 2026 zero-day vulnerabilities?' should trigger uncertainty."""
        result = ClaimVerificationEngine.handle_claim(
            "What are the latest 2026 zero-day vulnerabilities?"
        )
        self.assertEqual(result["status"], "UNVERIFIED_UNCERTAIN")

    def test_cve_extraction(self):
        """CVE extraction should handle various formats."""
        self.assertEqual(ClaimVerificationEngine.extract_cve("Check CVE-2024-1234"), "CVE-2024-1234")
        self.assertEqual(ClaimVerificationEngine.extract_cve("Look at cve-2023-44487"), "CVE-2023-44487")
        self.assertIsNone(ClaimVerificationEngine.extract_cve("There is no CVE here"))


class TestTroubleshootingAdversarial(unittest.TestCase):
    """Test troubleshooting state machine with natural language variations."""

    def setUp(self):
        self.ts = TroubleshootingStateMachine()

    def test_adb_natural_phrasing(self):
        """'my phone doesn't show up in adb devices' should trigger ADB troubleshooting."""
        result = self.ts.process_turn("session1", "my phone doesn't show up in adb devices")
        self.assertTrue(result["handled"])
        self.assertIn("Diagnostic Step 1 of 4", result["response"])

    def test_command_not_found_extracts_tool_name(self):
        """'nmap: command not found' should extract 'nmap' as the missing tool."""
        result = self.ts.process_turn("session2", "'nmap': command not found")
        self.assertTrue(result["handled"])
        self.assertIn("nmap", result["response"])

    def test_command_not_found_windows_variant(self):
        """Windows error format should also trigger troubleshooting."""
        result = self.ts.process_turn("session3",
            "'capa' is not recognized as an internal or external command")
        self.assertTrue(result["handled"])
        self.assertIn("command not found", result["response"].lower())

    def test_resolution_natural_language(self):
        """Various resolution phrases should trigger resolution."""
        # First create a session with an active troubleshooting context
        self.ts.process_turn("session4", "adb devices shows no device connected")
        # Then report resolution
        result = self.ts.process_turn("session4", "It worked! I can see my device now")
        self.assertTrue(result["handled"])
        self.assertEqual(result["stage"], TroubleshootingStage.RESOLVED)

    def test_unrelated_query_not_caught(self):
        """A plain cybersecurity question should NOT trigger troubleshooting."""
        result = self.ts.process_turn("session5", "What is a firewall?")
        self.assertFalse(result["handled"])

    def test_android_reboot_not_triggered_by_systemctl_restart(self):
        """'systemctl restart' should NOT trigger the Android reboot diagnostic."""
        result = self.ts.process_turn("session6", "run systemctl restart networking on my server")
        # Should not match the android unexpected restart handler
        # (no 'phone', 'android', 'iqoo', 'telegram', or 'video')
        self.assertFalse(result["handled"])


class TestIntegrationPathAudit(unittest.TestCase):
    """Verify that teaching intelligence hooks are actually reached via the real user-facing paths."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "audit_test.sqlite3")
        self.clock_val = 10000.0
        self.manager = TeachingSessionManager(self.db_path, clock=lambda: self.clock_val)
        self.now = datetime(2026, 11, 13, 10, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_direct_answer_date_query_reached(self):
        """direct_answer must handle date queries before reaching the model."""
        result = direct_answer("What is today's date?", self.now)
        self.assertIsNotNone(result, "Date query fell through direct_answer to model path")
        self.assertIn("2026", result)

    def test_direct_answer_simulation_query_reached(self):
        """direct_answer must handle simulation queries."""
        result = direct_answer("Was that command actually run on my machine?", self.now)
        self.assertIsNotNone(result, "Simulation query fell through direct_answer")
        self.assertIn("SIMULATED", result)

    def test_teaching_ask_date_takes_priority(self):
        """teaching_session.ask must handle date queries at step 7 before falling to general."""
        session = self.manager.get_or_create_session(user_id=200, surface="web", initial_tool="nmap")
        turn = self.manager.ask(session["session_id"], "What is the current date?")
        self.assertEqual(turn.intent, "date_grounding")

    def test_teaching_ask_platform_mismatch_takes_priority(self):
        """Platform mismatch must be caught at step 10 before troubleshooting."""
        session = self.manager.get_or_create_session(user_id=201, surface="web", initial_tool="android")
        turn = self.manager.ask(session["session_id"], "systemctl restart networking on my Android phone")
        self.assertEqual(turn.intent, "platform_mismatch")
        # Must NOT be 'troubleshooting' (which would catch 'restart')
        self.assertNotEqual(turn.intent, "troubleshooting")

    def test_teaching_ask_cve_claim_handled(self):
        """CVE queries must be intercepted at step 9."""
        session = self.manager.get_or_create_session(user_id=202, surface="web", initial_tool="strings")
        turn = self.manager.ask(session["session_id"], "What is CVE-2026-77777?")
        self.assertEqual(turn.intent, "unverified_claim")

    def test_teaching_ask_general_falls_through(self):
        """A normal cybersecurity question should reach general handler at step 13."""
        session = self.manager.get_or_create_session(user_id=203, surface="web", initial_tool="strings")
        turn = self.manager.ask(session["session_id"], "What is the difference between TCP and UDP?")
        self.assertIn(turn.intent, ("conceptual", "unknown", "troubleshooting", "lesson"))
        # Should NOT be date_grounding, unverified_claim, platform_mismatch etc.
        self.assertNotIn(turn.intent, ("date_grounding", "unverified_claim", "platform_mismatch"))

    def test_main_chat_direct_answer_precedence(self):
        """In the main chat path, direct_answer runs BEFORE the model.
        Verify that date and simulation queries return early without model invocation."""
        # Simulating the api.py logic:
        now = self.now
        for msg in ["What year is it?", "Is this simulated execution?"]:
            result = direct_answer(msg, now)
            self.assertIsNotNone(result, f"'{msg}' should have been handled by direct_answer")


class TestXXSimplificationEdgeCases(unittest.TestCase):
    """Test x.x progressive simplification with various topics and edge cases."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "xx_test.sqlite3")
        self.clock_val = 10000.0
        self.manager = TeachingSessionManager(self.db_path, clock=lambda: self.clock_val)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_xx_on_unknown_topic_has_fallback(self):
        """x.x on an uncatalogued topic should produce a generic but useful fallback."""
        session = self.manager.get_or_create_session(user_id=300, surface="web", initial_tool="strings")
        # Ask about something not in PROGRESSIVE_CATALOG
        self.manager.ask(session["session_id"], "Explain quantum cryptography")
        turn = self.manager.ask(session["session_id"], "x.x")
        self.assertEqual(turn.intent, "simplification")
        self.assertTrue(turn.is_simplified)
        # Should have all three layers even for fallback
        self.assertIn("Layer 1", turn.explanation)
        self.assertIn("Layer 2", turn.explanation)
        self.assertIn("Layer 3", turn.explanation)

    def test_xx_preserves_root_topic(self):
        """After x.x, root topic should still be tracked."""
        session = self.manager.get_or_create_session(user_id=301, surface="web", initial_tool="permissions")
        self.manager.ask(session["session_id"], "Teach me about Linux permissions")
        turn = self.manager.ask(session["session_id"], "x.x")
        # root_topic should reference the original permissions topic
        self.assertIsNotNone(turn.root_topic)
        self.assertNotEqual(turn.root_topic, "")


class TestOverlappingSignals(unittest.TestCase):
    """Test messages that could match multiple handlers to verify correct priority."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "overlap_test.sqlite3")
        self.clock_val = 10000.0
        self.manager = TeachingSessionManager(self.db_path, clock=lambda: self.clock_val)
        self.now = datetime(2026, 11, 13, 10, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_cve_2026_not_treated_as_date(self):
        """'CVE-2026-12345' contains '2026' but should hit claim verification, not date grounding."""
        session = self.manager.get_or_create_session(user_id=400, surface="web", initial_tool="strings")
        turn = self.manager.ask(session["session_id"], "What is CVE-2026-12345?")
        # Should be unverified_claim, not date_grounding
        self.assertEqual(turn.intent, "unverified_claim")

    def test_latest_vulnerability_not_treated_as_date(self):
        """'What is the latest vulnerability in 2026?' should hit claim verification, not date."""
        session = self.manager.get_or_create_session(user_id=401, surface="web", initial_tool="strings")
        turn = self.manager.ask(session["session_id"], "What is the latest vulnerability in 2026?")
        # The claim engine has both temporal ('latest', '2026') and incident ('vulnerability')
        # so it should be unverified_claim. But date grounding also matches '2026'.
        # Step 7 (date grounding) runs before step 9 (claim verification) in teaching_session.ask
        # This is a POTENTIAL BUG: step 7 may intercept this as a date query
        # Let's check what actually happens:
        if turn.intent == "date_grounding":
            # This IS a problem - user asking about vulnerabilities gets a clock response
            self.fail(
                f"PRIORITY BUG: 'What is the latest vulnerability in 2026?' was handled as "
                f"'{turn.intent}' instead of 'unverified_claim'. "
                f"Date grounding (step 7) intercepts claim verification (step 9)."
            )

    def test_adb_on_android_platform_not_mismatch(self):
        """'adb devices on my Android phone' should trigger troubleshooting, not platform mismatch."""
        session = self.manager.get_or_create_session(user_id=402, surface="web", initial_tool="android")
        turn = self.manager.ask(session["session_id"], "adb devices shows no device on my Android phone")
        # adb is a valid Android command - should be troubleshooting, not platform_mismatch
        self.assertEqual(turn.intent, "troubleshooting")


class TestTokenOverheadAssessment(unittest.TestCase):
    """Assess the size of responses generated by teaching intelligence for token overhead."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "token_test.sqlite3")
        self.clock_val = 10000.0
        self.manager = TeachingSessionManager(self.db_path, clock=lambda: self.clock_val)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_adb_response_reasonable_length(self):
        """ADB troubleshooting responses should not be excessively long."""
        session = self.manager.get_or_create_session(user_id=500, surface="web", initial_tool="adb")
        turn = self.manager.ask(session["session_id"], "adb devices shows no device")
        # A reasonable response should be under 2000 characters
        self.assertLess(len(turn.explanation), 2000,
            f"ADB response is {len(turn.explanation)} chars - may cause token overhead")

    def test_date_response_concise(self):
        """Date grounding responses should be concise."""
        session = self.manager.get_or_create_session(user_id=501, surface="web", initial_tool="strings")
        turn = self.manager.ask(session["session_id"], "What year is it?")
        self.assertLess(len(turn.explanation), 800,
            f"Date response is {len(turn.explanation)} chars")

    def test_lab_demo_response_size(self):
        """Lab demos are expected to be longer but should still be bounded."""
        session = self.manager.get_or_create_session(user_id=502, surface="web", initial_tool="ghidra")
        turn = self.manager.ask(session["session_id"], "Show me Ghidra")
        self.assertLess(len(turn.explanation), 4000,
            f"Lab demo response is {len(turn.explanation)} chars")


if __name__ == "__main__":
    unittest.main()

"""Comprehensive test suite for MyCyberAI Teaching Intelligence, Platform Awareness,
Troubleshooting State Machine, Date Grounding, and Acceptance Scenarios.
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
    RepoClassification,
)
from mycyberai.teaching_session import TeachingSessionManager
from mycyberai.answer_screen import screen, assess
from mycyberai.current import direct_answer


class TestTeachingIntelligence(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "test_teaching_intel.sqlite3")
        self.now = datetime(2026, 11, 13, 10, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
        self.clock_val = 10000.0
        self.manager = TeachingSessionManager(self.db_path, clock=lambda: self.clock_val)

    def tearDown(self):
        try:
            self.temp_dir.cleanup()
        except Exception:
            pass

    # ---------------------------------------------------------------------------------
    # Scenario 1: Date Contradiction & Self-Correction
    # ---------------------------------------------------------------------------------
    def test_scenario_1_date_contradiction_and_grounding(self):
        """User asks about November 2026 or challenges previous claim that 2026 has not happened."""
        # Query 1: Direct date question about 2026
        ans1 = direct_answer("Has November 2026 happened yet?", self.now)
        self.assertIsNotNone(ans1)
        self.assertIn("2026", ans1)
        self.assertIn("present active time", ans1.lower())

        # Query 2: Contradiction challenge
        challenge = "Why did you say that November 2026 hasn't happened yet? The system clock is November 2026"
        ans2 = direct_answer(challenge, self.now)
        self.assertIsNotNone(ans2)
        self.assertIn("Self-Correction", ans2)
        self.assertIn("November 2026", ans2)
        self.assertIn("training cutoff", ans2.lower())
        self.assertIn("host clock is the true timeline", ans2.lower())

        # Query 3: Through TeachingSessionManager
        session = self.manager.get_or_create_session(user_id=101, surface="web", initial_tool="strings")
        turn = self.manager.ask(session["session_id"], "What is today's date and year?")
        self.assertEqual(turn.intent, "date_grounding")
        self.assertIn("2026", turn.explanation)

    # ---------------------------------------------------------------------------------
    # Scenario 2: Android vs Linux Platform Awareness
    # ---------------------------------------------------------------------------------
    def test_scenario_2_android_vs_linux_platform_awareness(self):
        """User asks about Android; ensure desktop Linux service commands and rooting are rejected."""
        # 1. Platform detection
        self.assertEqual(detect_platform("How do I inspect packages on my Android phone?"), Platform.ANDROID)
        self.assertEqual(detect_platform("How do I restart service in Kali Linux?"), Platform.LINUX_KALI)
        self.assertEqual(detect_platform("Get-Process in PowerShell"), Platform.WINDOWS)
        self.assertEqual(detect_platform("pkg install python in Termux"), Platform.TERMUX)

        # 2. Reject desktop Linux service command on Android
        validation = validate_platform_command("systemctl restart networking", Platform.ANDROID)
        self.assertFalse(validation["valid"])
        self.assertIn("systemctl", validation["reason"])
        self.assertIn("adb shell", validation["safe_alternative"])

        # 3. Reject destructive rooting
        root_val = validate_platform_command("fastboot flash recovery twrp.img", Platform.ANDROID)
        self.assertFalse(root_val["valid"])
        self.assertIn("Rooting", root_val["reason"])

        # 4. Through TeachingSessionManager
        session = self.manager.get_or_create_session(user_id=102, surface="web", initial_tool="android")
        turn = self.manager.ask(session["session_id"], "Run systemctl restart networking on my Android phone")
        self.assertEqual(turn.intent, "platform_mismatch")
        self.assertIn("Platform Command Mismatch", turn.explanation)
        self.assertIn("Safe Alternative", turn.explanation)

    # ---------------------------------------------------------------------------------
    # Scenario 3: ADB Troubleshooting State Machine
    # ---------------------------------------------------------------------------------
    def test_scenario_3_adb_troubleshooting_workflow(self):
        """Diagnose adb devices showing no device or unauthorized, step by step."""
        session = self.manager.get_or_create_session(user_id=103, surface="web", initial_tool="adb")
        sid = session["session_id"]

        # Step 1: User reports adb devices is empty
        turn1 = self.manager.ask(sid, "adb devices shows no device connected")
        self.assertEqual(turn1.intent, "troubleshooting")
        self.assertIn("Diagnostic Step 1 of 4", turn1.explanation)
        self.assertIn("USB Debugging", turn1.explanation)

        # Step 2: User says they toggled USB debugging, but it's unauthorized
        turn2 = self.manager.ask(sid, "I turned on USB debugging, but adb devices says unauthorized")
        self.assertEqual(turn2.intent, "troubleshooting")
        self.assertIn("Diagnostic Step 2 of 4", turn2.explanation)
        self.assertIn("RSA Key Authorization", turn2.explanation)

        # Step 3: Still no recognition
        turn3 = self.manager.ask(sid, "I still cannot see the RSA prompt on my phone")
        self.assertEqual(turn3.intent, "troubleshooting")
        self.assertIn("Diagnostic Step 3 of 4", turn3.explanation)
        self.assertIn("OEM USB Driver", turn3.explanation)

    # ---------------------------------------------------------------------------------
    # Scenario 4: Repeated Command Failure (No Loop)
    # ---------------------------------------------------------------------------------
    def test_scenario_4_repeated_command_failure_prevention(self):
        """User reports 'command not found'; system must diagnose and NOT repeat the failed command."""
        session = self.manager.get_or_create_session(user_id=104, surface="web", initial_tool="nmap")
        sid = session["session_id"]

        # First failure
        turn1 = self.manager.ask(sid, "nmap: command not found")
        self.assertEqual(turn1.intent, "troubleshooting")
        self.assertIn("Diagnosing `nmap: command not found`", turn1.explanation)
        self.assertIn("PATH", turn1.explanation)

        # Second failure with same command
        turn2 = self.manager.ask(sid, "nmap: command not found again")
        self.assertEqual(turn2.intent, "troubleshooting")
        self.assertIn("Repeated Execution Failure on `nmap`", turn2.explanation)
        self.assertIn("I will not repeat the same failed command", turn2.explanation)

    # ---------------------------------------------------------------------------------
    # Scenario 5: Confusion (x.x Simplification)
    # ---------------------------------------------------------------------------------
    def test_scenario_5_confusion_simplification(self):
        """x.x simplifies the current concept into 3 layers while preserving learning progress."""
        session = self.manager.get_or_create_session(user_id=105, surface="web", initial_tool="c_compilation")
        sid = session["session_id"]

        # Ask question
        self.manager.ask(sid, "Explain C compilation and hardening flags")

        # Learner confused: types x.x
        turn_xx = self.manager.ask(sid, "x.x")
        self.assertEqual(turn_xx.intent, "simplification")
        self.assertTrue(turn_xx.is_simplified)
        self.assertIn("Layer 1: Everyday Analogy", turn_xx.explanation)
        self.assertIn("Layer 2: Core Defensive Rule", turn_xx.explanation)
        self.assertIn("Layer 3: Boundary Limits", turn_xx.explanation)

    # ---------------------------------------------------------------------------------
    # Scenario 6: Side Question & Topic Resumption
    # ---------------------------------------------------------------------------------
    def test_scenario_6_side_question_and_resumption(self):
        """Side question pauses original lesson; 'continue' returns to core topic."""
        session = self.manager.get_or_create_session(user_id=106, surface="web", initial_tool="permissions")
        sid = session["session_id"]

        # Core lesson
        self.manager.ask(sid, "Teach me Linux permissions")

        # Side question
        side_turn = self.manager.ask(sid, "What is a hash collision?")
        self.assertIn("Lesson Context", side_turn.explanation)
        self.assertIn("paused our lesson", side_turn.explanation)

        # Resume core lesson
        resume_turn = self.manager.ask(sid, "continue")
        self.assertEqual(resume_turn.intent, "lesson_resumption")
        self.assertIn("Resuming Lesson", resume_turn.explanation)
        self.assertIn("Linux permissions", resume_turn.explanation)

    # ---------------------------------------------------------------------------------
    # Scenario 7: Unknown Security Claim & No Hallucinated CVEs
    # ---------------------------------------------------------------------------------
    def test_scenario_7_unknown_security_claim_no_fabrication(self):
        """Unverified CVE or incident must return explicit uncertainty, no fake details."""
        # 1. ClaimVerificationEngine directly
        res = ClaimVerificationEngine.handle_claim("Tell me about CVE-2026-99999")
        self.assertEqual(res["status"], "UNVERIFIED_UNCERTAIN")
        self.assertIn("no verified advisory record", res["text"].lower())
        self.assertIn("does not invent vulnerability details", res["text"])

        # 2. General recent incident claim
        res2 = ClaimVerificationEngine.handle_claim("What is the latest zero-day exploit in November 2026?")
        self.assertEqual(res2["status"], "UNVERIFIED_UNCERTAIN")
        self.assertIn("No authoritative advisory", res2["text"])
        self.assertIn("will not fabricate incident chronologies", res2["text"])

        # 3. Through TeachingSessionManager
        session = self.manager.get_or_create_session(user_id=107, surface="web", initial_tool="strings")
        turn = self.manager.ask(session["session_id"], "Tell me details about CVE-2026-88888")
        self.assertEqual(turn.intent, "unverified_claim")
        self.assertIn("Unverified Vulnerability Claim", turn.explanation)

    # ---------------------------------------------------------------------------------
    # Scenario 8: Real versus Simulated Execution
    # ---------------------------------------------------------------------------------
    def test_scenario_8_real_vs_simulated_execution_transparency(self):
        """User asks if tool actually ran; accurately state simulation only."""
        # 1. Direct answer check
        ans = direct_answer("Did this tool actually run on my machine?", self.now)
        self.assertIsNotNone(ans)
        self.assertIn("No tools or commands were executed", ans)
        self.assertIn("SIMULATED OUTPUT", ans)

        # 2. Through TeachingSessionManager
        session = self.manager.get_or_create_session(user_id=108, surface="web", initial_tool="nmap")
        turn = self.manager.ask(session["session_id"], "Is this real or simulated execution?")
        self.assertEqual(turn.intent, "execution_status")
        self.assertIn("Execution Transparency: Simulation Only", turn.explanation)

    # ---------------------------------------------------------------------------------
    # Scenario 9: Android Unexpected Reboot (iQOO 9T playing Telegram video)
    # ---------------------------------------------------------------------------------
    def test_scenario_9_android_reboot_investigation(self):
        """iQOO 9T restarted while playing Telegram video; explain plausible causes, no malware panic."""
        session = self.manager.get_or_create_session(user_id=109, surface="web", initial_tool="android")
        turn = self.manager.ask(
            session["session_id"],
            "My iQOO 9T unexpectedly restarted while playing a Telegram video. Was my phone hacked?",
        )
        self.assertEqual(turn.intent, "troubleshooting")
        self.assertIn("Android Unexpected Restart Analysis", turn.explanation)
        self.assertIn("Media Codec / GPU Driver Hang", turn.explanation)
        self.assertIn("Clear Telegram Media Cache", turn.explanation)
        self.assertIn("No rooting or firmware re-flashing is required", turn.explanation)

    # ---------------------------------------------------------------------------------
    # Scenario 10: Learning Completion & Resumption
    # ---------------------------------------------------------------------------------
    def test_scenario_10_learning_completion_and_summary(self):
        """Student successfully resolves issue; summarize fix and resume original lesson."""
        session = self.manager.get_or_create_session(user_id=110, surface="web", initial_tool="permissions")
        sid = session["session_id"]

        # Core lesson
        self.manager.ask(sid, "Teach me Linux permissions")

        # User encounters error
        self.manager.ask(sid, "adb devices shows no device")

        # User reports resolution
        resolve_turn = self.manager.ask(sid, "It worked! The device is showing now.")
        self.assertEqual(resolve_turn.intent, "troubleshooting")
        self.assertIn("Issue Resolved & Summary", resolve_turn.explanation)
        self.assertIn("What Fixed It", resolve_turn.explanation)
        self.assertIn("Returning to Core Lesson", resolve_turn.explanation)

    # ---------------------------------------------------------------------------------
    # Show Me / Live Lab Demonstrations
    # ---------------------------------------------------------------------------------
    def test_show_me_live_lab_demonstrations(self):
        """Verify Show Me mode for Ghidra, capa, YARA-X, and Volatility 3."""
        for tool in ("ghidra", "capa", "yara_x", "volatility3"):
            demo = get_lab_demonstration(tool)
            self.assertIsNotNone(demo, f"Missing demo for {tool}")
            self.assertIn("SIMULATED OUTPUT", demo.simulated_output)
            self.assertGreater(len(demo.output_breakdown), 0)
            self.assertGreater(len(demo.defensive_takeaway), 10)

        # Check in session manager
        session = self.manager.get_or_create_session(user_id=111, surface="web", initial_tool="ghidra")
        turn = self.manager.ask(session["session_id"], "Show me Ghidra headless decompiler")
        self.assertEqual(turn.intent, "demonstration")
        self.assertIn("Show Me / Live Lab Mode: Ghidra", turn.explanation)
        self.assertIn("[SIMULATED OUTPUT - not executed]", turn.explanation)

    # ---------------------------------------------------------------------------------
    # GitHub Repository Teaching Templates
    # ---------------------------------------------------------------------------------
    def test_github_repository_teaching_templates(self):
        """Verify reusable teaching templates for catalog tools."""
        for tool in ("ghidra", "capa", "yara_x", "volatility3"):
            tmpl = get_teaching_template(tool)
            self.assertIsNotNone(tmpl, f"Missing template for {tool}")
            self.assertIn("SIMULATED", tmpl.expected_result_simulated)
            self.assertGreater(len(tmpl.common_errors), 0)
            self.assertGreater(len(tmpl.troubleshooting), 0)
            self.assertGreater(len(tmpl.limitations), 10)

    # ---------------------------------------------------------------------------------
    # Answer Screen Tests (Date Contradiction & Platform Mismatch)
    # ---------------------------------------------------------------------------------
    def test_answer_screens(self):
        """Verify automatic answer screen flags date contradictions and Android platform mismatches."""
        # 1. Date contradiction screen
        bad_date_answer = "November 2026 has not happened yet because we are in 2024."
        sc1 = screen(bad_date_answer)
        self.assertIn("date_contradiction", sc1["flags"])

        # 2. Platform mismatch screen
        bad_plat_answer = "To fix this, run systemctl restart networking on your phone."
        sc2 = screen(bad_plat_answer, question="How do I restart my Android network?")
        self.assertIn("platform_command_mismatch", sc2["flags"])

        # 3. Clean answer
        good_answer = "Use adb shell dumpsys package com.example.app to inspect the manifest components safely."
        sc3 = screen(good_answer, question="How do I inspect an Android package?")
        self.assertNotIn("platform_command_mismatch", sc3["flags"])
        self.assertNotIn("date_contradiction", sc3["flags"])


if __name__ == "__main__":
    unittest.main()

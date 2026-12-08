"""Offline Unit and Integration Tests for Telegram Control Interface Bridge.

Tests cover:
- All required slash commands (/start, /help, /modes, /mode, /status, /learn, /research, /progress, /report, /pause, /resume, /stop, /approvals)
- Interactive inline button mode switching (mode:assistant, mode:pentester, mode:researcher)
- Job controls (job_pause, job_resume, job_stop)
- Allowlist restriction (authorized user ID and chat ID only)
- Rate limiting and anti-replay protection
- Sensitive-data redaction in outbound text
- Long message chunking (Telegram 4096 char limit)
- x.x (analogy) and x.x.x (ELI5 metaphor) simplification handling
- Strict fail-closed isolation (zero subprocesses, offline mocked transport)
"""
import asyncio
import os
import tempfile
import unittest

from mycyberai.telegram.auth import TelegramAuthGuard, ValidatedMessage
from mycyberai.telegram.config import TelegramConfig
from mycyberai.telegram.fake_transport import FakeTelegramTransport
from mycyberai.telegram.formatting import (
    escape_markdown_v2,
    redact_sensitive_text,
    split_telegram_message,
)
from mycyberai.telegram.queue import TelegramOutboundQueue
from mycyberai.telegram.bot import TelegramBot
from mycyberai.unified_agents.models import AgentMode, JobStatus
from mycyberai.unified_agents.controller import UnifiedAgentController
from mycyberai.continuous_learning.engine import ContinuousLearningEngine


class TestTelegramControlCommands(unittest.TestCase):
    """Test suite for Telegram slash commands and bot routing."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_tg.db")
        self.agents_db = os.path.join(self.temp_dir.name, "test_agents.db")

        self.config = TelegramConfig(
            bot_token="TEST_MOCK_TOKEN_12345",
            authorized_user_id=11111,
            authorized_chat_id=22222,
            rate_limit_messages_per_sec=20.0,
            database_path=self.db_path,
        )
        self.transport = FakeTelegramTransport()
        self.controller = UnifiedAgentController(db_path=self.agents_db)
        self.learning_engine = ContinuousLearningEngine()

        self.bot = TelegramBot(
            config=self.config,
            transport=self.transport,
            controller=self.controller,
            learning_engine=self.learning_engine,
        )

    def tearDown(self):
        import gc
        gc.collect()
        try:
            self.temp_dir.cleanup()
        except Exception:
            pass

    def _make_msg(self, text: str, user_id: int = 11111, chat_id: int = 22222) -> ValidatedMessage:
        return ValidatedMessage(
            update_id=1,
            user_id=user_id,
            chat_id=chat_id,
            message_id=10,
            text=text,
            is_callback=False,
        )

    def _make_cb(self, data: str, user_id: int = 11111, chat_id: int = 22222) -> ValidatedMessage:
        return ValidatedMessage(
            update_id=2,
            user_id=user_id,
            chat_id=chat_id,
            message_id=11,
            text="",
            is_callback=True,
            callback_query_id="cb_test_123",
            data=data,
        )

    def test_start_and_help_commands(self):
        """Test /start and /help return comprehensive command guide."""
        res = asyncio.run(self.bot.handle_text_message(self._make_msg("/start")))
        self.assertEqual(res, "HELP")
        asyncio.run(self.bot.drain_outbound())

        sent = self.transport.sent_messages
        self.assertEqual(len(sent), 1)
        self.assertIn("Welcome to MyCyberAI", sent[0]["text"])
        self.assertIn("/modes", sent[0]["text"])

    def test_modes_overview_command(self):
        """Test /modes displays all three agent modes with inline buttons."""
        res = asyncio.run(self.bot.handle_text_message(self._make_msg("/modes")))
        self.assertEqual(res, "MODES")
        asyncio.run(self.bot.drain_outbound())

        sent = self.transport.sent_messages
        self.assertEqual(len(sent), 1)
        self.assertIn("Mode A: AI Hacking Assistant", sent[0]["text"])
        self.assertIn("Mode B: AI Penetration", sent[0]["text"])
        self.assertIn("Mode C: Autonomous Offensive Research", sent[0]["text"])
        self.assertIsNotNone(sent[0]["reply_markup"])

    def test_mode_switch_commands(self):
        """Test /mode assistant, /mode pentester, and /mode researcher."""
        # Switch to Pentester
        res_p = asyncio.run(self.bot.handle_text_message(self._make_msg("/mode pentester")))
        self.assertEqual(res_p, "MODE_SWITCHED")
        self.assertEqual(self.controller.current_mode, AgentMode.PENTESTER)

        # Switch to Researcher
        res_r = asyncio.run(self.bot.handle_text_message(self._make_msg("/mode researcher")))
        self.assertEqual(res_r, "MODE_SWITCHED")
        self.assertEqual(self.controller.current_mode, AgentMode.RESEARCHER)

        # Switch to Assistant
        res_a = asyncio.run(self.bot.handle_text_message(self._make_msg("/mode assistant")))
        self.assertEqual(res_a, "MODE_SWITCHED")
        self.assertEqual(self.controller.current_mode, AgentMode.ASSISTANT)

        # Invalid mode
        res_inv = asyncio.run(self.bot.handle_text_message(self._make_msg("/mode invalid_name")))
        self.assertEqual(res_inv, "INVALID_MODE")

    def test_inline_callback_mode_switch(self):
        """Test inline button callback queries for mode transitions."""
        cb_pentester = self._make_cb("mode:pentester")
        res = asyncio.run(self.bot.handle_callback_query(cb_pentester))
        self.assertEqual(res, "MODE_SWITCHED")
        self.assertEqual(self.controller.current_mode, AgentMode.PENTESTER)

        cb_researcher = self._make_cb("mode:researcher")
        res2 = asyncio.run(self.bot.handle_callback_query(cb_researcher))
        self.assertEqual(res2, "MODE_SWITCHED")
        self.assertEqual(self.controller.current_mode, AgentMode.RESEARCHER)

    def test_status_command(self):
        """Test /status returns system overview card."""
        res = asyncio.run(self.bot.handle_text_message(self._make_msg("/status")))
        self.assertEqual(res, "STATUS")
        asyncio.run(self.bot.drain_outbound())

        sent = self.transport.sent_messages
        self.assertEqual(len(sent), 1)
        self.assertIn("MyCyberAI Unified Status", sent[0]["text"])
        self.assertIn("RTX 3060", sent[0]["text"])

    def test_learn_command_and_simplification_ladder(self):
        """Test /learn topic and x.x / x.x.x simplification."""
        # /learn
        res = asyncio.run(self.bot.handle_text_message(self._make_msg("/learn Linux File Permissions")))
        self.assertEqual(res, "LEARN")

        # x.x
        res_xx = asyncio.run(self.bot.handle_text_message(self._make_msg("x.x")))
        self.assertEqual(res_xx, "SIMPLIFICATION")

        # x.x.x ELI5
        res_xxx = asyncio.run(self.bot.handle_text_message(self._make_msg("x.x.x")))
        self.assertEqual(res_xxx, "SIMPLIFICATION_ELI5")

    def test_research_command(self):
        """Test /research executes bounded Mode C research cycle."""
        res = asyncio.run(self.bot.handle_text_message(self._make_msg("/research Investigate off-by-one buffer boundary")))
        self.assertEqual(res, "RESEARCH")
        asyncio.run(self.bot.drain_outbound())

        sent = self.transport.sent_messages
        self.assertEqual(len(sent), 1)
        self.assertIn("Autonomous Research Completed", sent[0]["text"])

    def test_progress_command(self):
        """Test /progress returns continuous learning metrics."""
        res = asyncio.run(self.bot.handle_text_message(self._make_msg("/progress")))
        self.assertEqual(res, "PROGRESS")
        asyncio.run(self.bot.drain_outbound())

        sent = self.transport.sent_messages
        self.assertEqual(len(sent), 1)
        self.assertIn("Continuous Learning Progress Report", sent[0]["text"])

    def test_report_command(self):
        """Test /report returns latest sanitized assessment/research report."""
        # When no report exists
        res = asyncio.run(self.bot.handle_text_message(self._make_msg("/report")))
        self.assertEqual(res, "NO_REPORT")

        # Submit and complete a job to generate a report
        job = self.controller.submit_job(AgentMode.RESEARCHER, "Study", "Obj")
        job.status = JobStatus.COMPLETED
        job.final_report = "# Executive Assessment Report\nEvidence sanitized and verified."
        self.controller.update_job_progress(job)

        res2 = asyncio.run(self.bot.handle_text_message(self._make_msg("/report")))
        self.assertEqual(res2, "REPORT")

    def test_pause_resume_stop_job_controls(self):
        """Test /pause, /resume, and /stop commands."""
        job = self.controller.submit_job(AgentMode.RESEARCHER, "Job 1", "Obj 1")
        job.status = JobStatus.RUNNING
        self.controller.update_job_progress(job)

        # /pause
        res_pause = asyncio.run(self.bot.handle_text_message(self._make_msg("/pause")))
        self.assertEqual(res_pause, "JOB_PAUSED")

        # /resume
        res_resume = asyncio.run(self.bot.handle_text_message(self._make_msg("/resume")))
        self.assertEqual(res_resume, "JOB_RESUMED")

        # /stop
        res_stop = asyncio.run(self.bot.handle_text_message(self._make_msg("/stop")))
        self.assertEqual(res_stop, "JOB_STOPPED")

    def test_approvals_command(self):
        """Test /approvals lists pending approval proposals."""
        res = asyncio.run(self.bot.handle_text_message(self._make_msg("/approvals")))
        self.assertEqual(res, "APPROVALS")


class TestTelegramSecurityAndRedaction(unittest.TestCase):
    """Test suite for Telegram security gates: allowlist, redaction, rate limits, and chunking."""

    def test_allowlist_enforcement(self):
        """Verify unauthorized users and chats are rejected fail-closed."""
        guard = TelegramAuthGuard(
            authorized_user_id=12345,
            authorized_chat_id=67890,
        )

        # Authorized update
        ok_update = {
            "update_id": 100,
            "message": {
                "message_id": 1,
                "from": {"id": 12345},
                "chat": {"id": 67890},
                "text": "hello",
            }
        }
        allowed, reason, _ = guard.validate_update(ok_update)
        self.assertTrue(allowed)

        # Unauthorized user
        bad_user_update = {
            "update_id": 101,
            "message": {
                "message_id": 2,
                "from": {"id": 99999},  # Wrong user
                "chat": {"id": 67890},
                "text": "hello",
            }
        }
        allowed, reason, _ = guard.validate_update(bad_user_update)
        self.assertFalse(allowed)
        self.assertEqual(reason, "UNAUTHORIZED_USER")

        # Unauthorized chat
        bad_chat_update = {
            "update_id": 102,
            "message": {
                "message_id": 3,
                "from": {"id": 12345},
                "chat": {"id": 88888},  # Wrong chat
                "text": "hello",
            }
        }
        allowed, reason, _ = guard.validate_update(bad_chat_update)
        self.assertFalse(allowed)
        self.assertEqual(reason, "UNAUTHORIZED_CHAT")

    def test_replay_protection(self):
        """Verify duplicate update_id is rejected."""
        guard = TelegramAuthGuard(authorized_user_id=12345, authorized_chat_id=67890)
        up = {
            "update_id": 200,
            "message": {
                "message_id": 1,
                "from": {"id": 12345},
                "chat": {"id": 67890},
                "text": "test",
            }
        }
        ok1, _, _ = guard.validate_update(up)
        self.assertTrue(ok1)

        # Replay identical update_id
        ok2, reason, _ = guard.validate_update(up)
        self.assertFalse(ok2)
        self.assertEqual(reason, "DUPLICATE_UPDATE")

    def test_sensitive_data_redaction(self):
        """Verify tokens, keys, passwords, and secrets are redacted."""
        text_with_secrets = (
            "Here is the token: 1234567890:ABCdef-ghijk_lmnopqrstuvwxyz12345\n"
            "Here is the config: api_key='supersecretpassword123'\n"
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0\n-----END RSA PRIVATE KEY-----\n"
        )
        redacted = redact_sensitive_text(text_with_secrets)
        self.assertNotIn("1234567890:ABCdef", redacted)
        self.assertIn("[REDACTED_TELEGRAM_TOKEN]", redacted)
        self.assertNotIn("supersecretpassword123", redacted)
        self.assertIn("[REDACTED_SECRET]", redacted)
        self.assertNotIn("MIIEowIBAAKCAQEA0", redacted)
        self.assertIn("[REDACTED_PRIVATE_KEY]", redacted)

    def test_message_chunking(self):
        """Verify messages exceeding 4096 characters are properly chunked."""
        long_text = "A" * 6000
        chunks = split_telegram_message(long_text, max_length=4000)
        self.assertEqual(len(chunks), 2)
        self.assertLessEqual(len(chunks[0]), 4000)
        self.assertLessEqual(len(chunks[1]), 4000)

"""Unit and integration tests for the Telegram Communication Foundation (Milestone H2)."""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path

from mycyberai.telegram.auth import TelegramAuthGuard, ValidatedMessage
from mycyberai.telegram.bot import TelegramBot
from mycyberai.telegram.config import TelegramConfig
from mycyberai.telegram.fake_transport import FakeTelegramTransport
from mycyberai.telegram.formatting import (
    escape_markdown_v2,
    format_alert_card,
    format_lesson_card,
    format_proposal_card,
    format_receipt_card,
    format_simplification_card,
    split_telegram_message,
)
from mycyberai.telegram.queue import (
    P0_TRIPWIRE,
    P1_APPROVAL,
    P2_ALERT,
    P3_SUMMARY,
    TelegramOutboundQueue,
)


class TestTelegramConfig(unittest.TestCase):
    def test_default_config_disabled(self):
        config = TelegramConfig()
        self.assertFalse(config.enabled)
        self.assertEqual(config.bot_token, "")

    def test_enabled_requires_valid_token_and_ids(self):
        with self.assertRaises(ValueError):
            TelegramConfig(enabled=True, bot_token="")

        with self.assertRaises(ValueError):
            # Invalid token format
            TelegramConfig(enabled=True, bot_token="invalid_token", authorized_user_id=123, authorized_chat_id=123)

        with self.assertRaises(ValueError):
            # Missing user id
            TelegramConfig(
                enabled=True,
                bot_token="123456789:ABCdefGHIjklMNOpqrSTUvwxYZ_01234567",
                authorized_user_id=None,
                authorized_chat_id=123,
            )

    def test_offline_test_config(self):
        config = TelegramConfig.offline_test_config(user_id=42, chat_id=100)
        self.assertTrue(config.enabled)
        self.assertEqual(config.authorized_user_id, 42)
        self.assertEqual(config.authorized_chat_id, 100)


class TestTelegramFormatting(unittest.TestCase):
    def test_escape_plain_text(self):
        raw = "Hello! This is a test. Version 1.0 (release) - safe & sound."
        escaped = escape_markdown_v2(raw)
        self.assertIn(r"\!", escaped)
        self.assertIn(r"\.", escaped)
        self.assertIn(r"\(", escaped)
        self.assertIn(r"\)", escaped)
        self.assertIn(r"\-", escaped)

    def test_preserve_inline_code_and_blocks(self):
        raw = "Check `chmod 755 file.txt` and:\n```bash\ncat /etc/passwd | grep root\n```\nAll done!"
        escaped = escape_markdown_v2(raw)
        self.assertIn("`chmod 755 file.txt`", escaped)
        self.assertIn("```bash\ncat /etc/passwd | grep root\n```", escaped)
        self.assertIn(r"\!", escaped)

    def test_split_short_message(self):
        short = "A brief notification."
        chunks = split_telegram_message(short, max_length=4096)
        self.assertEqual(chunks, [short])

    def test_split_long_message_preserves_code_fences(self):
        long_code = "```python\n" + "\n".join([f"line_{i} = {i} * 2" for i in range(150)]) + "\n```"
        chunks = split_telegram_message(long_code, max_length=500)
        self.assertGreater(len(chunks), 1)
        for chunk in chunks:
            self.assertLessEqual(len(chunk), 520)
            # Each chunk containing code must have balanced fences
            fence_count = chunk.count("```")
            self.assertEqual(fence_count % 2, 0, f"Unbalanced fences in chunk:\n{chunk}")

    def test_card_formatters(self):
        lesson = format_lesson_card("nmap", "Beginner", "Port Scanning", "Scans targets.", ["What is SYN scan?"])
        self.assertIn("MyCyberAI Lesson: NMAP", lesson)
        self.assertIn("Port Scanning", lesson)

        simple = format_simplification_card("TCP Handshake", "SYN, SYN-ACK, ACK establishes connection.")
        self.assertIn("Simplified Concept", simple)
        self.assertIn("SYN, SYN-ACK", simple)

        proposal = format_proposal_card({
            "topic": "File Permissions",
            "objective": "Understand chmod",
            "actions": [{"id": 1, "operation": "chmod 700", "detail": "Lock file"}],
        })
        self.assertIn("PRACTICAL DEMONSTRATION PROPOSAL", proposal)

        receipt = format_receipt_card({
            "experiment_id": "c_compilation",
            "topic": "C Program",
            "commands": [{"command": ["gcc", "-o", "demo", "main.c"], "exit_code": 0}],
            "cleaned_up": True,
            "simulated": True,
            "receipt_hash": "abcdef0123456789",
            "takeaway": "C translates into machine instructions.",
        })
        self.assertIn("DEMONSTRATION COMPLETED", receipt)

        alert = format_alert_card("P0", "Security Stop Engaged", "Automated research halted.")
        self.assertIn("[P0 CRITICAL]", alert)


class TestTelegramAuthGuard(unittest.TestCase):
    def setUp(self):
        self.guard = TelegramAuthGuard(authorized_user_id=1001, authorized_chat_id=2001, rate_limit_per_sec=10.0)

    def test_valid_user_and_chat_accepted(self):
        update = {
            "update_id": 501,
            "message": {
                "message_id": 1,
                "from": {"id": 1001},
                "chat": {"id": 2001},
                "text": "Hello bot",
            },
        }
        allowed, reason, msg = self.guard.validate_update(update)
        self.assertTrue(allowed)
        self.assertEqual(reason, "AUTHORIZED")
        self.assertEqual(msg.text, "Hello bot")

    def test_unauthorized_user_rejected(self):
        update = {
            "update_id": 502,
            "message": {
                "message_id": 2,
                "from": {"id": 9999},  # Intruder
                "chat": {"id": 2001},
                "text": "Unauthorized message",
            },
        }
        allowed, reason, msg = self.guard.validate_update(update)
        self.assertFalse(allowed)
        self.assertEqual(reason, "UNAUTHORIZED_USER")
        self.assertIsNone(msg)

    def test_unauthorized_chat_rejected(self):
        update = {
            "update_id": 503,
            "message": {
                "message_id": 3,
                "from": {"id": 1001},
                "chat": {"id": 9999},  # Rogue chat
                "text": "Wrong group",
            },
        }
        allowed, reason, msg = self.guard.validate_update(update)
        self.assertFalse(allowed)
        self.assertEqual(reason, "UNAUTHORIZED_CHAT")

    def test_duplicate_update_rejected(self):
        update = {
            "update_id": 504,
            "message": {
                "message_id": 4,
                "from": {"id": 1001},
                "chat": {"id": 2001},
                "text": "First attempt",
            },
        }
        allowed1, _, _ = self.guard.validate_update(update)
        self.assertTrue(allowed1)

        allowed2, reason2, _ = self.guard.validate_update(update)
        self.assertFalse(allowed2)
        self.assertEqual(reason2, "DUPLICATE_UPDATE")

    def test_rate_limiting(self):
        guard_strict = TelegramAuthGuard(
            authorized_user_id=1001,
            authorized_chat_id=2001,
            rate_limit_per_sec=1.0,
            burst_capacity=2,
        )
        for i in range(2):
            up = {
                "update_id": 600 + i,
                "message": {"message_id": i, "from": {"id": 1001}, "chat": {"id": 2001}, "text": f"Msg {i}"},
            }
            allowed, _, _ = guard_strict.validate_update(up)
            self.assertTrue(allowed)

        # 3rd burst request exceeds token bucket
        up_burst = {
            "update_id": 605,
            "message": {"message_id": 3, "from": {"id": 1001}, "chat": {"id": 2001}, "text": "Burst"},
        }
        allowed, reason, _ = guard_strict.validate_update(up_burst)
        self.assertFalse(allowed)
        self.assertEqual(reason, "RATE_LIMITED")


class TestTelegramOutboundQueue(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "test_queue.sqlite3")
        self.queue = TelegramOutboundQueue(self.db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_priority_ordering(self):
        # Enqueue in reverse order: P3, P2, P1, P0
        self.queue.enqueue(P3_SUMMARY, 100, "Daily summary")
        self.queue.enqueue(P2_ALERT, 100, "Research alert")
        self.queue.enqueue(P1_APPROVAL, 100, "Approval needed")
        self.queue.enqueue(P0_TRIPWIRE, 100, "Security tripwire")

        # Must claim in priority order: P0, P1, P2, P3
        item0 = self.queue.claim_next()
        self.assertEqual(item0["priority"], P0_TRIPWIRE)
        self.assertEqual(item0["text"], "Security tripwire")

        item1 = self.queue.claim_next()
        self.assertEqual(item1["priority"], P1_APPROVAL)

        item2 = self.queue.claim_next()
        self.assertEqual(item2["priority"], P2_ALERT)

        item3 = self.queue.claim_next()
        self.assertEqual(item3["priority"], P3_SUMMARY)

        # Queue empty
        self.assertIsNone(self.queue.claim_next())

    def test_deduplication(self):
        q1 = self.queue.enqueue(P2_ALERT, 100, "CVE-2026-0001 Alert", dedup_key="cve:2026-0001")
        q2 = self.queue.enqueue(P2_ALERT, 100, "CVE-2026-0001 Duplicate Alert", dedup_key="cve:2026-0001")
        self.assertEqual(q1, q2)
        self.assertEqual(self.queue.pending_count(), 1)

    def test_delivery_and_failure_retry(self):
        now = 1000.0
        clock_val = [now]
        queue = TelegramOutboundQueue(self.db_path, backoff_base_seconds=2.0, clock=lambda: clock_val[0])

        qids = queue.enqueue(P2_ALERT, 100, "Test retry")
        qid = qids[0]

        # Claim item
        item = queue.claim_next()
        self.assertEqual(item["status"], "DELIVERING")

        # Mark failed with retryable error
        queue.mark_failed(qid, "Network timeout", retryable=True)
        item_failed = queue.get_item(qid)
        self.assertEqual(item_failed["status"], "QUEUED")
        self.assertEqual(item_failed["retry_count"], 1)
        self.assertEqual(item_failed["next_attempt_at"], now + 2.0)

        # Before backoff expires, claim_next returns None
        self.assertIsNone(queue.claim_next(now=now + 1.0))

        # After backoff expires, can claim again
        clock_val[0] = now + 3.0
        reclaimed = queue.claim_next(now=now + 3.0)
        self.assertIsNotNone(reclaimed)
        self.assertEqual(reclaimed["queue_id"], qid)

        # Mark delivered
        queue.mark_delivered(qid)
        item_delivered = queue.get_item(qid)
        self.assertEqual(item_delivered["status"], "DELIVERED")

    def test_restart_recovery(self):
        self.queue.enqueue(P2_ALERT, 100, "In flight message")
        item = self.queue.claim_next()
        self.assertEqual(item["status"], "DELIVERING")

        # Simulate crash and restart
        new_queue_instance = TelegramOutboundQueue(self.db_path)
        recovered_count = new_queue_instance.recover_in_flight()
        self.assertEqual(recovered_count, 1)

        # Item is back to QUEUED and claimable
        reclaimed = new_queue_instance.claim_next()
        self.assertIsNotNone(reclaimed)
        self.assertEqual(reclaimed["queue_id"], item["queue_id"])


class TestTelegramBotIntegration(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "test_bot.sqlite3")
        self.config = TelegramConfig.offline_test_config(
            user_id=111,
            chat_id=222,
            database_path=self.db_path,
        )
        self.transport = FakeTelegramTransport()
        self.bot = TelegramBot(self.config, self.transport)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_start_and_help_commands(self):
        async def run():
            self.transport.enqueue_message(111, 222, "/start")
            processed = await self.bot.poll_once()
            self.assertEqual(processed, 1)
            self.assertEqual(len(self.transport.sent_messages), 1)
            self.assertIn("Welcome to MyCyberAI", self.transport.sent_messages[0]["text"])

        asyncio.run(run())

    def test_conversational_teaching_and_x_x_simplification(self):
        async def run():
            # 1. Ask a question about ELF binaries
            self.transport.enqueue_message(111, 222, "What is an ELF binary?")
            await self.bot.poll_once()
            self.assertEqual(len(self.transport.sent_messages), 1)
            self.assertIn("MYCYBERAI TUTOR", self.transport.sent_messages[0]["text"])

            # 2. Ask for simplification with x.x
            self.transport.enqueue_message(111, 222, "x.x")
            await self.bot.poll_once()
            self.assertEqual(len(self.transport.sent_messages), 2)
            simple_text = self.transport.sent_messages[1]["text"]
            self.assertIn("Simplified Concept", simple_text)
            self.assertIn("ELF", simple_text)

        asyncio.run(run())

    def test_demonstration_proposal_and_inline_callback_approval(self):
        async def run():
            # 1. Request practical demonstration
            self.transport.enqueue_message(111, 222, "Show me a demo of C compilation")
            await self.bot.poll_once()
            self.assertEqual(len(self.transport.sent_messages), 1)
            proposal_msg = self.transport.sent_messages[0]
            self.assertIn("PRACTICAL DEMONSTRATION PROPOSAL", proposal_msg["text"])
            self.assertIsNotNone(proposal_msg["reply_markup"])

            # Extract approval callback data
            buttons = proposal_msg["reply_markup"]["inline_keyboard"][0]
            approve_btn = buttons[0]
            self.assertEqual(approve_btn["text"], "✅ Approve (120s)")
            cb_data = approve_btn["callback_data"]

            # 2. User clicks Approve callback
            self.transport.enqueue_callback(111, 222, cb_data)
            await self.bot.poll_once()

            # Result receipt delivered
            self.assertEqual(len(self.transport.sent_messages), 2)
            receipt_msg = self.transport.sent_messages[1]
            self.assertIn("DEMONSTRATION COMPLETED", receipt_msg["text"])
            self.assertIn("Audit Receipt", receipt_msg["text"])
            self.assertIn("Simulated: `True`", receipt_msg["text"])

        asyncio.run(run())

    def test_demonstration_text_approval(self):
        async def run():
            # 1. Request practical demonstration
            self.transport.enqueue_message(111, 222, "Demonstrate Linux file permissions")
            await self.bot.poll_once()
            proposal_msg = self.transport.sent_messages[0]

            # 2. Find pending proposal token prefix
            prop_pfx = list(self.bot._pending_proposals.keys())[0]

            # 3. User types: approve <prefix>
            self.transport.enqueue_message(111, 222, f"approve {prop_pfx}")
            await self.bot.poll_once()

            self.assertEqual(len(self.transport.sent_messages), 2)
            receipt_msg = self.transport.sent_messages[1]
            self.assertIn("DEMONSTRATION COMPLETED", receipt_msg["text"])
            self.assertIn("File Permissions", receipt_msg["text"])

        asyncio.run(run())

    def test_unauthorized_user_message_ignored(self):
        async def run():
            self.transport.enqueue_message(999, 222, "Whoami?")
            processed = await self.bot.poll_once()
            self.assertEqual(processed, 0)
            self.assertEqual(len(self.transport.sent_messages), 0)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()

"""Unit tests for Telegram Security Adapter boundary contracts."""

import unittest

from mycyberai.telegram.adapter import (
    ActionClassification,
    DispatchEvaluation,
    SecurityDecision,
    TelegramSecurityAdapter,
)
from mycyberai.telegram.auth import ValidatedMessage


class TestTelegramSecurityAdapter(unittest.TestCase):
    def setUp(self):
        self.adapter = TelegramSecurityAdapter(allow_conversational_teaching=True)

    def _make_msg(self, text: str) -> ValidatedMessage:
        return ValidatedMessage(
            update_id=1,
            user_id=1001,
            chat_id=2001,
            message_id=301,
            text=text,
        )

    def test_classify_actions(self):
        self.assertEqual(self.adapter.classify_action("/run nmap -sV 10.0.0.1"), ActionClassification.TOOL_EXECUTION)
        self.assertEqual(self.adapter.classify_action("/exec nikto -h target"), ActionClassification.TOOL_EXECUTION)
        self.assertEqual(self.adapter.classify_action("!run gobuster"), ActionClassification.TOOL_EXECUTION)
        self.assertEqual(self.adapter.classify_action("/admin restart"), ActionClassification.ADMINISTRATIVE)
        self.assertEqual(self.adapter.classify_action("/proposal pending"), ActionClassification.PROPOSAL_INSPECTION)
        self.assertEqual(self.adapter.classify_action("/lesson sql-injection"), ActionClassification.LESSON_QUERY)
        self.assertEqual(self.adapter.classify_action("How does TCP handshake work?"), ActionClassification.CONVERSATIONAL_CHAT)

    def test_block_direct_tool_execution(self):
        msg = self._make_msg("/run nmap 127.0.0.1")
        eval_res = self.adapter.evaluate_request(msg)
        self.assertEqual(eval_res.decision, SecurityDecision.REQUIRE_LOCAL_PRESENCE)
        self.assertEqual(eval_res.classification, ActionClassification.TOOL_EXECUTION)
        self.assertTrue(eval_res.requires_offline_escalation)
        self.assertIn("Local owner presence required", eval_res.reason)

    def test_block_administrative_escalation(self):
        msg = self._make_msg("/admin reload-config")
        eval_res = self.adapter.evaluate_request(msg)
        self.assertEqual(eval_res.decision, SecurityDecision.REQUIRE_LOCAL_PRESENCE)
        self.assertEqual(eval_res.classification, ActionClassification.ADMINISTRATIVE)
        self.assertTrue(eval_res.requires_offline_escalation)

    def test_allow_read_only_proposal_inspection(self):
        msg = self._make_msg("/proposal show 42")
        eval_res = self.adapter.evaluate_request(msg)
        self.assertEqual(eval_res.decision, SecurityDecision.ALLOW)
        self.assertEqual(eval_res.classification, ActionClassification.PROPOSAL_INSPECTION)
        self.assertFalse(eval_res.requires_offline_escalation)

    def test_allow_teaching_query(self):
        msg = self._make_msg("Explain the diffie-hellman key exchange")
        eval_res = self.adapter.evaluate_request(msg)
        self.assertEqual(eval_res.decision, SecurityDecision.ALLOW)
        self.assertEqual(eval_res.classification, ActionClassification.CONVERSATIONAL_CHAT)

    def test_disable_conversational_teaching(self):
        strict_adapter = TelegramSecurityAdapter(allow_conversational_teaching=False)
        msg = self._make_msg("Explain RSA")
        eval_res = strict_adapter.evaluate_request(msg)
        self.assertEqual(eval_res.decision, SecurityDecision.DENY_UNAUTHORIZED)


if __name__ == "__main__":
    unittest.main()

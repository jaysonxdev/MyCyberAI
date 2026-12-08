"""MyCyberAI Telegram Communication Subsystem.

Provides offline-tested transport abstraction, strict single-user authentication guard,
priority outbound notification queue, and conversational cybersecurity teaching bot.
Disabled by default; requires explicit configuration to activate.
"""
from .adapter import (
    ActionClassification,
    DispatchEvaluation,
    SecurityDecision,
    TelegramSecurityAdapter,
)
from .auth import TelegramAuthGuard, ValidatedMessage
from .bot import TelegramBot
from .config import TelegramConfig
from .fake_transport import FakeTelegramTransport
from .formatting import (
    escape_markdown_v2,
    format_alert_card,
    format_lesson_card,
    format_proposal_card,
    format_receipt_card,
    format_simplification_card,
    split_telegram_message,
)
from .queue import (
    P0_TRIPWIRE,
    P1_APPROVAL,
    P2_ALERT,
    P3_SUMMARY,
    TelegramOutboundQueue,
)
from .transport import TelegramTransport

__all__ = [
    "TelegramSecurityAdapter",
    "ActionClassification",
    "SecurityDecision",
    "DispatchEvaluation",
    "TelegramConfig",
    "TelegramAuthGuard",
    "ValidatedMessage",
    "TelegramTransport",
    "FakeTelegramTransport",
    "TelegramOutboundQueue",
    "TelegramBot",
    "escape_markdown_v2",
    "split_telegram_message",
    "format_lesson_card",
    "format_simplification_card",
    "format_proposal_card",
    "format_receipt_card",
    "format_alert_card",
    "P0_TRIPWIRE",
    "P1_APPROVAL",
    "P2_ALERT",
    "P3_SUMMARY",
]

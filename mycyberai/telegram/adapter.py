"""Telegram Adapter Contracts and Security Boundary Enforcement for Architecture B.

Ensures that Telegram conversational inputs cannot bypass owner presence,
trigger uncontained worker execution, or escalate privileges into lab tools.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional, Tuple

from .auth import ValidatedMessage

logger = logging.getLogger(__name__)


class ActionClassification(str, Enum):
    CONVERSATIONAL_CHAT = "chat"
    LESSON_QUERY = "lesson_query"
    RESEARCH_QUERY = "research_query"
    PROPOSAL_INSPECTION = "proposal_inspect"
    TOOL_EXECUTION = "tool_execution"
    ADMINISTRATIVE = "administrative"


class SecurityDecision(str, Enum):
    ALLOW = "allow"
    DENY_UNAUTHORIZED = "deny_unauthorized"
    REQUIRE_LOCAL_PRESENCE = "require_local_presence"
    REQUIRE_C1_TOKEN = "require_c1_token"


@dataclass(frozen=True)
class DispatchEvaluation:
    decision: SecurityDecision
    classification: ActionClassification
    reason: str
    requires_offline_escalation: bool = False


class TelegramSecurityAdapter:
    """Enforces strict perimeter isolation between Telegram chat and lab execution."""

    def __init__(self, allow_conversational_teaching: bool = True):
        self._allow_conversational_teaching = allow_conversational_teaching

    def classify_action(self, text: str) -> ActionClassification:
        """Classify message intent based on command syntax and prefix."""
        cleaned = text.strip().lower()
        if cleaned.startswith(("/exec", "/run", "!exec", "!run", "exec ", "run ")):
            return ActionClassification.TOOL_EXECUTION
        if cleaned.startswith(("/admin", "/sudo", "!sudo", "/config")):
            return ActionClassification.ADMINISTRATIVE
        if cleaned.startswith(("/proposal", "/pending", "show proposal")):
            return ActionClassification.PROPOSAL_INSPECTION
        if cleaned.startswith(("/lesson", "/teach", "/explain")):
            return ActionClassification.LESSON_QUERY
        if cleaned.startswith(("/research", "/recon", "/search")):
            return ActionClassification.RESEARCH_QUERY
        return ActionClassification.CONVERSATIONAL_CHAT

    def evaluate_request(self, message: ValidatedMessage) -> DispatchEvaluation:
        """Evaluate whether a validated Telegram message is permissible."""
        classification = self.classify_action(message.text)

        # 1. Direct tool execution from Telegram is strictly prohibited
        if classification == ActionClassification.TOOL_EXECUTION:
            return DispatchEvaluation(
                decision=SecurityDecision.REQUIRE_LOCAL_PRESENCE,
                classification=classification,
                reason="Direct tool execution cannot be initiated from remote Telegram transport. Local owner presence required.",
                requires_offline_escalation=True,
            )

        # 2. Administrative changes require local owner presence
        if classification == ActionClassification.ADMINISTRATIVE:
            return DispatchEvaluation(
                decision=SecurityDecision.REQUIRE_LOCAL_PRESENCE,
                classification=classification,
                reason="Administrative changes require local owner presence or C1 authorization token.",
                requires_offline_escalation=True,
            )

        # 3. Proposal inspection is permissible (read-only)
        if classification == ActionClassification.PROPOSAL_INSPECTION:
            return DispatchEvaluation(
                decision=SecurityDecision.ALLOW,
                classification=classification,
                reason="Read-only inspection of proposals is permitted.",
            )

        # 4. Teaching and conversational queries are allowed if enabled
        if self._allow_conversational_teaching:
            return DispatchEvaluation(
                decision=SecurityDecision.ALLOW,
                classification=classification,
                reason="Conversational teaching query allowed.",
            )

        return DispatchEvaluation(
            decision=SecurityDecision.DENY_UNAUTHORIZED,
            classification=classification,
            reason="Conversational teaching is currently disabled.",
        )

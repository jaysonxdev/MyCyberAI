"""Adaptive pedagogical tutor and educational adapters for Supervised Lab (Phase 10F).

Provides:
- 3-tier 'x.x' progressive simplification ladder (Analogy -> Decomposition -> Minimal model)
  for proposed actions and command outputs.
- Side-question answering while preserving active lab session context.
- Standalone integration bridges for:
  - Kali Learning Academy
  - Cybersecurity Investigation Lab
  - Teaching Studio
- Strict rejection of unearned self-reported confidence.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from mycyberai.academy.adaptive import (
    SELF_REPORT_PATTERNS,
    CONFUSION_PATTERNS,
    RETURN_PATTERNS,
)
from .models import LabSession, ActionProposal, ExerciseDefinition
from .exercises import get_exercise


class SupervisedLabTutor:
    """Adaptive learning coordinator tailored for supervised cybersecurity exercises."""

    def __init__(self, exercise: Optional[ExerciseDefinition] = None):
        self.exercise = exercise

    def handle_chat_turn(
        self,
        session: LabSession,
        active_proposal: Optional[ActionProposal],
        user_message: str,
    ) -> Dict[str, Any]:
        """Process learner input against adaptive pedagogical conventions."""
        msg = (user_message or "").strip()
        low = msg.lower()

        # 1. Handle Self-Reported Mastery (strictly rejected without evidence)
        for pattern in SELF_REPORT_PATTERNS:
            if re.search(pattern, low, re.IGNORECASE):
                return {
                    "action": "self_report_rejected",
                    "handled": True,
                    "response": (
                        "In MyCyberAI's Supervised Lab, self-reporting does not authorize actions or establish mastery. "
                        "Practical exercises require explicit scope definition, risk review, and human authorization "
                        "for each proposed action. Let's inspect the current exercise objectives together!"
                    ),
                    "session_id": session.session_id,
                }

        # 2. Handle 'go back' / resume
        for pattern in RETURN_PATTERNS:
            if re.search(pattern, low, re.IGNORECASE):
                ex_title = session.exercise_title
                return {
                    "action": "resumed_context",
                    "handled": True,
                    "response": (
                        f"Resuming your supervised lab context on: **{ex_title}**.\n\n"
                        f"Current Scope: Allowed hosts ({', '.join(session.scope.allowed_hosts) or 'Local'}).\n"
                        f"Status: **{session.status.value}** ({session.action_count}/{session.max_actions} actions taken).\n"
                        f"Review the proposed simulated actions when ready to proceed."
                    ),
                    "session_id": session.session_id,
                }

        # 3. Handle 'x.x' / Confusion (3-tier progressive simplification)
        for pattern in CONFUSION_PATTERNS:
            if re.search(pattern, low, re.IGNORECASE):
                levels = []
                if active_proposal and self.exercise:
                    # Find matching predefined action simplification
                    for act in self.exercise.predefined_actions:
                        if act.action_type == active_proposal.action_type:
                            levels = act.simplification_levels
                            break

                if not levels:
                    levels = [
                        "Analogy: Think of this action like safely inspecting an electrical fuse box with protective gloves on.",
                        "Decomposition: 1. Review what command will run. 2. Verify it only touches approved test targets. 3. Click Approve.",
                        "Minimal: The system asks for your permission before testing anything.",
                    ]

                return {
                    "action": "progressive_simplification",
                    "handled": True,
                    "level": 1,
                    "response": (
                        f"### 💡 Supervised Lab Guide (Simpler Explanation)\n\n"
                        f"{levels[0]}\n\n"
                        f"---\n"
                        f"*Safety Note: Every practical action requires your explicit approval before running in the simulator.*"
                    ),
                    "session_id": session.session_id,
                }

        # 4. Handle Side Questions
        if self._is_side_question(msg):
            answer = self._generate_side_question_answer(msg)
            return {
                "action": "side_question_answered",
                "handled": True,
                "response": (
                    f"### 🔍 Technical Concept Note\n\n"
                    f"{answer}\n\n"
                    f"---\n"
                    f"*Your active exercise **{session.exercise_title}** remains open. Say `go back` or click an action to continue.*"
                ),
                "session_id": session.session_id,
            }

        return {
            "action": "guidance",
            "handled": False,
            "response": (
                f"### 🛡️ Supervised Lab Assistant\n\n"
                f"You are working on **{session.exercise_title}**.\n"
                f"- **Mode:** {session.execution_mode}\n"
                f"- **Scope:** {', '.join(session.scope.allowed_hosts) or 'Local Lab Node'}\n\n"
                f"*Tip: Review the proposed action, check the target and risk level, then click 'Approve' to simulate.*"
            ),
            "session_id": session.session_id,
        }

    def _is_side_question(self, text: str) -> bool:
        low = text.lower()
        side_indicators = [
            r"\b(?:what\s+is|what\s+does|how\s+does|can\s+you\s+explain|tell\s+me\s+about)\b",
            r"\b(?:suid|sgid|fhs|permissions|sockets|audit\s+log|quarantine|order\s+of\s+volatility)\b",
        ]
        return any(re.search(ind, low) for ind in side_indicators)

    def _generate_side_question_answer(self, text: str) -> str:
        low = text.lower()
        if "suid" in low:
            return (
                "**SUID (Set User ID)**:\n"
                "A Linux file permission flag (numeric 4000) that allows a user to execute a binary with the permissions "
                "of the file owner (typically root). Binaries like `/usr/bin/passwd` require SUID so normal users can update "
                "their password in `/etc/shadow`."
            )
        elif "fhs" in low or "filesystem" in low:
            return (
                "**Filesystem Hierarchy Standard (FHS)**:\n"
                "Defines directory conventions on Linux: `/bin` (essential user binaries), `/etc` (host-specific system configs), "
                "`/var` (variable data like logs and mail queues), and `/usr` (secondary user utilities)."
            )
        elif "socket" in low or "port" in low:
            return (
                "**Listening Network Sockets**:\n"
                "A network socket represents an endpoint for communication. When a server program opens a listening socket "
                "(e.g., port 22 or port 80), it waits for incoming network packets. Sockets bound to `127.0.0.1` are internal-only, "
                "while `0.0.0.0` listens on all network interfaces."
            )
        elif "volatility" in low:
            return (
                "**Order of Volatility** (RFC 3227):\n"
                "Prioritizes digital evidence collection from most fragile to least fragile: "
                "1. CPU registers & cache, 2. Routing tables & RAM (volatile memory), 3. Temporary files, 4. Hard disk storage, "
                "5. Remote logging, 6. Physical archival media."
            )
        else:
            return (
                f"**Supervised Concept Note:**\n"
                f"You asked about *'{text}'*. In supervised labs, every command is verified against authorized scopes and "
                f"risk parameters before execution in the offline simulator."
            )

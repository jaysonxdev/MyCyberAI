"""Adaptive pedagogical integration for the Investigation Lab (Phase 9D).

Reuses established MyCyberAI teaching conventions from Phase 8:
- 'x.x' progressive simplification ladder (Analogy -> Decomposition -> Minimal model).
- Side-question answering while preserving active investigation step bookmark.
- 'go back' context restoration.
- Rejection of self-reported mastery without evidence-backed investigation completion.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from mycyberai.academy.adaptive import (
    SELF_REPORT_PATTERNS,
    CONFUSION_PATTERNS,
    RETURN_PATTERNS,
)
from .models import InvestigationScenario, GuidedStep, InvestigationSessionState


class InvestigationAdaptiveTutor:
    """Adaptive tutor tailored for the Cybersecurity Investigation Lab."""

    def __init__(self, scenario: Optional[InvestigationScenario] = None):
        self.scenario = scenario

    def handle_turn(
        self,
        session_state: InvestigationSessionState,
        user_message: str,
    ) -> Dict[str, Any]:
        """Process learner input against adaptive pedagogical conventions."""
        msg = (user_message or "").strip()
        low = msg.lower()
        session_state.interaction_count += 1

        active_step = self._get_active_step(session_state)

        # 1. Handle Self-Reported Mastery (strictly rejected without evidence)
        for pattern in SELF_REPORT_PATTERNS:
            if re.search(pattern, low, re.IGNORECASE):
                return {
                    "action": "self_report_rejected",
                    "handled": True,
                    "response": (
                        "In MyCyberAI's Investigation Lab, self-reporting does not establish case resolution or mastery. "
                        "Incident findings require substantiated evidence citations, objective hypothesis validation, "
                        "and a complete post-incident report. Please work through the guided decision steps!"
                    ),
                    "current_step_id": session_state.current_step_id,
                }

        # 2. Handle 'go back' / resume from side-question or review
        for pattern in RETURN_PATTERNS:
            if re.search(pattern, low, re.IGNORECASE):
                if session_state.bookmarked_step_id:
                    restored_step_id = session_state.bookmarked_step_id
                    session_state.current_step_id = restored_step_id
                    session_state.in_side_question = False
                    session_state.bookmarked_step_id = None

                    step_obj = self._get_step_by_id(restored_step_id)
                    title = step_obj.title if step_obj else restored_step_id
                    return {
                        "action": "returned_to_bookmark",
                        "handled": True,
                        "response": (
                            f"Resuming your investigation at step: **{title}**.\n\n"
                            f"Objective: {step_obj.objective if step_obj else 'Continue your analysis.'}\n\n"
                            f"What are your findings for this step?"
                        ),
                        "current_step_id": restored_step_id,
                    }
                else:
                    return {
                        "action": "return_no_bookmark",
                        "handled": True,
                        "response": (
                            f"You are currently at step **{active_step.title if active_step else session_state.current_step_id}**. "
                            f"Inspect the evidence artifacts or enter your findings to proceed."
                        ),
                        "current_step_id": session_state.current_step_id,
                    }

        # 3. Handle 'x.x' / Confusion (3-tier progressive simplification)
        for pattern in CONFUSION_PATTERNS:
            if re.search(pattern, low, re.IGNORECASE):
                session_state.confusion_count += 1

                if not active_step:
                    return {
                        "action": "confused_no_step",
                        "handled": True,
                        "response": "I see you would like a simpler explanation. Please start an active scenario first so I can tailor the explanation.",
                    }

                levels = active_step.simplification_levels or []
                max_level = len(levels)

                # Advance simplification index (1-indexed)
                current_lvl = session_state.simplification_level
                next_lvl = min(current_lvl + 1, max_level) if max_level > 0 else 1
                session_state.simplification_level = next_lvl

                if levels and next_lvl <= len(levels):
                    explanation = levels[next_lvl - 1]
                else:
                    explanation = (
                        f"**Core Objective:**\n{active_step.objective}\n\n"
                        f"Focus only on the key evidence for this step: {', '.join(active_step.required_evidence_ids)}. "
                        f"What specific log line or term feels confusing?"
                    )

                tier_names = ["1 (Analogy)", "2 (Decomposition)", "3 (Minimal Model)"]
                tier_label = tier_names[next_lvl - 1] if next_lvl <= len(tier_names) else f"{next_lvl}"

                return {
                    "action": "progressive_simplification",
                    "handled": True,
                    "level": next_lvl,
                    "response": (
                        f"### 💡 Simpler Explanation — Level {tier_label}\n\n"
                        f"{explanation}\n\n"
                        f"---\n"
                        f"*Tip: If this is still unclear, say `x.x` again for the next level, or ask a specific side question.*"
                    ),
                    "current_step_id": active_step.step_id,
                }

        # 4. Handle Side Questions
        if self._is_side_question(msg):
            if not session_state.bookmarked_step_id and active_step:
                session_state.bookmarked_step_id = active_step.step_id
            session_state.in_side_question = True

            answer = self._generate_side_question_answer(msg)
            step_title = active_step.title if active_step else "your investigation"
            return {
                "action": "side_question_answered",
                "handled": True,
                "response": (
                    f"### 🔍 Side Question Note\n\n"
                    f"{answer}\n\n"
                    f"---\n"
                    f"*We paused your investigation on **{step_title}**. Say `go back` or click **Resume** when you are ready to continue.*"
                ),
                "current_step_id": session_state.current_step_id,
            }

        # 5. General investigative query / hint request
        return {
            "action": "investigation_guidance",
            "handled": False,
            "response": (
                f"### 🕵️ Investigator Guidance\n\n"
                f"You are currently analyzing: **{active_step.title if active_step else 'the scenario'}**.\n"
                f"- **Goal:** {active_step.objective if active_step else 'Inspect artifacts.'}\n"
                f"- **Evidence to review:** {', '.join(active_step.required_evidence_ids) if active_step else 'All artifacts'}\n\n"
                f"*Hint: Submit your findings with evidence citations, or say `x.x` for a simpler view.*"
            ),
            "current_step_id": session_state.current_step_id,
        }

    def _get_active_step(self, session_state: InvestigationSessionState) -> Optional[GuidedStep]:
        if not self.scenario or not self.scenario.guided_steps:
            return None
        for step in self.scenario.guided_steps:
            if step.step_id == session_state.current_step_id:
                return step
        return self.scenario.guided_steps[0]

    def _get_step_by_id(self, step_id: str) -> Optional[GuidedStep]:
        if not self.scenario or not self.scenario.guided_steps:
            return None
        for step in self.scenario.guided_steps:
            if step.step_id == step_id:
                return step
        return None

    def _is_side_question(self, text: str) -> bool:
        low = text.lower()
        side_indicators = [
            r"\b(?:what\s+is|what\s+does|how\s+does|can\s+you\s+explain|tell\s+me\s+about)\b",
            r"\b(?:what's|define|difference\s+between|why\s+is\s+there)\b",
            r"\b(?:dns|spf|dkim|dmarc|psexec|vssadmin|linpeas|shadow|fastcgi|reverse\s+shell)\b",
        ]
        return any(re.search(ind, low) for ind in side_indicators)

    def _generate_side_question_answer(self, text: str) -> str:
        low = text.lower()
        if "spf" in low or "dkim" in low or "dmarc" in low:
            return (
                "**SPF, DKIM, and DMARC** are email authentication protocols:\n"
                "- **SPF (Sender Policy Framework)**: Lists authorized sending mail servers for a domain.\n"
                "- **DKIM (DomainKeys Identified Mail)**: Adds a cryptographic digital signature verifying email integrity.\n"
                "- **DMARC**: Instructs receivers what to do if SPF or DKIM fails (`p=none` monitors, `p=quarantine` moves to spam, `p=reject` drops)."
            )
        elif "vssadmin" in low or "shadow" in low:
            return (
                "**Volume Shadow Copies (`vssadmin`)**:\n"
                "In Windows, Shadow Copies are point-in-time snapshots of disk volumes. "
                "Ransomware adversaries routinely run `vssadmin.exe delete shadows /all /quiet` before encrypting disks "
                "to eliminate local system restore points and prevent disaster recovery."
            )
        elif "psexec" in low:
            return (
                "**PsExec**:\n"
                "A Sysinternals utility that allows executing processes on remote Windows systems over SMB (port 445). "
                "Adversaries frequently abuse PsExec for lateral movement across internal enterprise workstations and servers."
            )
        elif "reverse shell" in low or "netcat" in low or "nc" in low:
            return (
                "**Reverse Shell**:\n"
                "A connection initiated by a compromised target machine *outward* to an attacker's listener host. "
                "Because internal firewalls typically permit outbound connections while blocking inbound unsolicited traffic, "
                "reverse shells allow attackers to bypass inbound firewall boundaries."
            )
        elif "500" in low or "status code" in low:
            return (
                "**HTTP Status 500 (Internal Server Error)**:\n"
                "Indicates that the web server or backend application encountered an unhandled exception or crash while processing the request. "
                "During SQL injection attempts, a 500 code frequently indicates a syntax error in the malformed SQL query rather than successful data extraction."
            )
        elif "linpeas" in low:
            return (
                "**LinPEAS (Linux Privilege Escalation Awesome Script)**:\n"
                "An open-source reconnaissance script that searches for possible paths to escalate privileges on Linux/Unix systems "
                "(misconfigured cron jobs, weak file permissions, readable password hashes, sudo privileges)."
            )
        else:
            return (
                f"**Technical Concept Note:**\n"
                f"You asked about *'{text}'*. In security investigations, understanding supporting protocols and tools "
                f"helps you correlate raw log lines with attacker intentions without making unsupported assumptions."
            )

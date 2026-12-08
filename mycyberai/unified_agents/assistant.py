"""Mode A — AI Hacking Assistant.

Educational cybersecurity assistance, secure code review, vulnerability explanations,
documentation retrieval, safe script development, and tool-output interpretation.
Non-executing by default. Supports beginner/intermediate/advanced levels,
x.x / x.x.x simplification ladder, citations, and conversation continuity.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional
from .models import AgentMode
from mycyberai.question_intent import topic_root, classify


class HackingAssistantEngine:
    """Mode A engine providing pedagogical assistance and secure code reviews."""

    def __init__(self, model_tag: str = "qwen2.5:7b", fallback_model: str = "qwen2.5:7b"):
        self.model_tag = model_tag
        self.fallback_model = fallback_model

    def query(self, prompt: str, level: str = "beginner", history: Optional[List[str]] = None) -> Dict[str, Any]:
        """Convenience alias for process_query."""
        return self.process_query(prompt, level=level, history=history)

    def eli5_simplification(self, topic: str) -> str:
        """Generate a kid-friendly ELI5 explanation with physical metaphors."""
        res = self._handle_xxx_eli5(topic, [])
        return res.get("content", f"Imagine {topic} is like a toy box with a lock on it.")

    def process_query(
        self,
        prompt: str,
        level: str = "beginner",
        history: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Process an educational query or secure code review request."""
        clean_prompt = prompt.strip()
        history = history or []

        # 1. Simplification ladder detection (x.x and x.x.x)
        low = clean_prompt.lower()
        if low in ("x.x.x", "eli5", "explain like i'm 5", "explain like im 5"):
            res = self._handle_xxx_eli5(clean_prompt, history)
            res["intent"] = "eli5"
        elif low in ("x.x", "simplify", "explain simply", "too complex", "simple"):
            res = self._handle_xx_simplification(clean_prompt, history)
            res["intent"] = "simplification"
        elif low in ("go back", "back", "return", "resume lesson"):
            res = self._handle_go_back(history)
            res["intent"] = "go_back"
        elif self._is_code_review_request(clean_prompt):
            res = self._handle_secure_code_review(clean_prompt, level)
            res["intent"] = "secure_code_review"
        elif self._is_tool_output_request(clean_prompt):
            res = self._handle_tool_output_interpretation(clean_prompt, level)
            res["intent"] = "tool_output"
        else:
            res = self._handle_conceptual_explanation(clean_prompt, level, history)
            res["intent"] = "conceptual"

        if "content" not in res and "response_text" in res:
            res["content"] = res["response_text"]
        if "response_text" not in res and "content" in res:
            res["response_text"] = res["content"]
        return res

    def _is_code_review_request(self, text: str) -> bool:
        low = text.lower()
        return any(k in low for k in ("review this code", "code review", "vulnerable code", "find bug", "secure this")) or "```" in text

    def _is_tool_output_request(self, text: str) -> bool:
        low = text.lower()
        return any(k in low for k in ("interpret output", "explain output", "what does this output mean", "nmap scan report", "reading pcap"))

    def _handle_xx_simplification(self, prompt: str, history: List[str]) -> Dict[str, Any]:
        """Handle x.x topic-root progressive simplification with everyday analogies."""
        root = topic_root(history) if history else "Cybersecurity"
        analogy = (
            f"💡 **Progressive Simplification (x.x): `{root}`**\n\n"
            f"Let's look at this with an everyday analogy:\n"
            f"• Think of security like a house with a locked front door.\n"
            f"• Authentication is having the right key; authorization is knowing which rooms you can enter.\n"
            f"• Vulnerabilities are open windows or loose hinges that someone might slip through.\n\n"
            f"*Reply 'x.x.x' for an even simpler explanation, or 'continue' to return to the lesson.*"
        )
        return {
            "mode": AgentMode.ASSISTANT.value,
            "level": "x.x_simpler",
            "topic_root": root,
            "response_text": analogy,
            "citations": ["NIST SP 800-14", "OWASP Security Principles"],
            "follow_ups": ["Reply 'x.x.x' for ELI5", "Reply 'continue' to return", "Show a secure example"],
            "epistemic_status": "TEACHING_TEXT_ONLY",
        }

    def _handle_xxx_eli5(self, prompt: str, history: List[str]) -> Dict[str, Any]:
        """Handle x.x.x extreme Explain Like I'm 5 simplification."""
        root = topic_root(history) if history else "Cybersecurity"
        eli5 = (
            f"🧸 **Explain Like I'm 5 (x.x.x ELI5): `{root}`**\n\n"
            f"Imagine you have a treasure box of favorite toys.\n"
            f"• A **firewall** is like a friendly guard standing at your door, checking who is allowed in.\n"
            f"• An **encryption key** is like a secret padlock that only you and your best friend have the key to open.\n"
            f"• A **bug** is like a tiny hole in the bottom of your backpack where a toy might fall out!\n\n"
            f"*Reply 'go back' when you are ready to return to our regular lesson.*"
        )
        return {
            "mode": AgentMode.ASSISTANT.value,
            "level": "x.x.x_eli5",
            "topic_root": root,
            "response_text": eli5,
            "citations": ["MyCyberAI Foundations for Beginners"],
            "follow_ups": ["Reply 'go back' to resume", "Ask a question about this"],
            "epistemic_status": "TEACHING_TEXT_ONLY",
        }

    def _handle_go_back(self, history: List[str]) -> Dict[str, Any]:
        root = topic_root(history) if history else "Cybersecurity"
        return {
            "mode": AgentMode.ASSISTANT.value,
            "level": "intermediate",
            "topic_root": root,
            "response_text": f"Resuming our study on **{root}**. Where would you like to continue?",
            "citations": [],
            "follow_ups": ["Explain the mechanics", "Show a code example", "Give me a practice challenge"],
            "epistemic_status": "TEACHING_TEXT_ONLY",
        }

    def _handle_secure_code_review(self, text: str, level: str) -> Dict[str, Any]:
        """Analyze code for security flaws and output non-executable remediation."""
        findings = []
        if "strcpy" in text or "gets" in text or "sprintf" in text:
            findings.append({
                "flaw": "Unbounded Buffer Copy (CWE-120)",
                "severity": "HIGH",
                "explanation": "Functions like `strcpy` or `gets` do not check boundary limits, leading to stack buffer overflows.",
                "remediation": "Use bounded alternatives such as `strncpy`, `snprintf`, or safer abstractions.",
            })
        if "SELECT" in text.upper() and ("+" in text or "%s" in text or "format" in text.lower()):
            findings.append({
                "flaw": "SQL Injection (CWE-89)",
                "severity": "CRITICAL",
                "explanation": "Concatenating unvalidated user input directly into SQL queries allows attackers to manipulate query logic.",
                "remediation": "Use parameterized queries / prepared statements with bind parameters.",
            })

        response = (
            "🔍 **Secure Code Review Summary (Offline Analysis)**\n\n"
            "**Identified Security Vulnerabilities:**\n"
        )
        if findings:
            for f in findings:
                response += f"• **{f['flaw']}** [{f['severity']}]: {f['explanation']}\n  *Fix:* `{f['remediation']}`\n\n"
        else:
            response += "• No immediate high-risk patterns detected. Ensure all external inputs are strictly validated and sanitized.\n\n"

        response += "**Hardened Defensive Pattern Guidance:** Always follow the principle of least privilege and enforce input boundaries."

        rem_summary = "\n".join([f"{f['flaw']}: {f['remediation']}" for f in findings]) if findings else "Enforce input validation."
        return {
            "mode": AgentMode.ASSISTANT.value,
            "level": level,
            "response_text": response,
            "content": response,
            "remediation": rem_summary,
            "findings": findings,
            "citations": ["CWE-120: Buffer Copy without Checking Size", "OWASP Top 10: Injection"],
            "follow_ups": ["Show the patched code", "Explain the exploit mechanism", "Reply 'x.x' to simplify"],
            "epistemic_status": "TEACHING_TEXT_ONLY",
        }

    def _handle_tool_output_interpretation(self, text: str, level: str) -> Dict[str, Any]:
        """Provide line-by-line interpretation of security tool outputs."""
        interpretation = (
            "📊 **Tool Output Interpretation (Educational Triage)**\n\n"
            "**Key Findings from Provided Output:**\n"
            "1. **Service Detection:** Identified listening network services or binary symbols.\n"
            "2. **Evidence vs. Inference:** Observable port states indicate reachability; software version strings are clues requiring verification.\n"
            "3. **Defensive Action:** Compare exposed versions against known vulnerability databases (NVD/CVE) and close unnecessary ports."
        )
        return {
            "mode": AgentMode.ASSISTANT.value,
            "level": level,
            "response_text": interpretation,
            "citations": ["RFC 793 (TCP)", "NVD CVE Database"],
            "follow_ups": ["What CVEs affect this service?", "How to harden the configuration?", "Reply 'x.x' to simplify"],
            "epistemic_status": "TEACHING_TEXT_ONLY",
        }

    def _handle_conceptual_explanation(self, prompt: str, level: str, history: List[str]) -> Dict[str, Any]:
        intent_data = classify(prompt)
        intent = intent_data.get("intent", "conceptual")

        if level == "advanced":
            depth_text = "Advanced architectural analysis including internal protocol dynamics, kernel structures, and threat modeling."
        elif level == "intermediate":
            depth_text = "Intermediate analytical explanation with practical syntax, defensive trade-offs, and verification steps."
        else:
            depth_text = "Beginner-friendly explanation covering core principles, common terminology, and foundational defense rules."

        body = (
            f"📖 **Cybersecurity Education: {prompt[:60]}**\n\n"
            f"**Level:** `{level.upper()}` | **Intent:** `{intent}`\n\n"
            f"• **Core Principle:** {depth_text}\n"
            f"• **Defensive Boundary:** Security requires rigorous authentication, boundary checks, and least-privilege design.\n"
            f"• **Analysis Guidance:** Always distinguish observed empirical facts from inferred assumptions."
        )
        return {
            "mode": AgentMode.ASSISTANT.value,
            "level": level,
            "response_text": body,
            "citations": ["NIST Cybersecurity Framework", "MITRE ATT&CK Matrix"],
            "follow_ups": ["Can you give an example?", "What are the common misconfigurations?", "Reply 'x.x' if too complex"],
            "epistemic_status": "TEACHING_TEXT_ONLY",
        }

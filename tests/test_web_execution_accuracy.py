"""Regression and technical accuracy tests for web execution boundaries and ambiguous incidents.

Verifies:
1. Distinction between PHP server-side execution, browser JavaScript, stored XSS,
   and actual server-side code injection.
2. Answer screening detects the fallacy that embedding PHP inside HTML <script> tags
   or stored comments causes server-side PHP execution on page render.
3. Ambiguous historical incidents (e.g. 'the php attack in 2026') prompt clarification
   and source verification rather than invented fictional narratives.
4. Legitimate cybersecurity lessons on PHP, Stored XSS, and real CVEs are NOT blocked.
"""
from datetime import datetime, timezone, timedelta
import unittest

from mycyberai.teaching_intelligence import ClaimVerificationEngine
from mycyberai.answer_screen import screen, php_execution_fallacy, fictional_attack_claim
from mycyberai.current import direct_answer


class TestWebExecutionAccuracy(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 11, 13, 10, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))

    # -------------------------------------------------------------------------
    # 1. Ambiguous Incident Detection & Clarification
    # -------------------------------------------------------------------------
    def test_ambiguous_php_attack_2026_prompts_clarification(self):
        """'how did the php attack in 2026 happen' must return UNVERIFIED_UNCERTAIN
        with clarification options, NOT invent an attack."""
        res = ClaimVerificationEngine.handle_claim("how did the php attack in 2026 happen")
        self.assertEqual(res["status"], "UNVERIFIED_UNCERTAIN")
        self.assertIn("Unverified / Ambiguous Incident Claim", res["text"])
        self.assertIn("PHP", res["text"])
        self.assertIn("CVE-2024-4577", res["text"])
        self.assertIn("Clarification & Study Guidance", res["text"])
        # Must refuse to invent attack
        self.assertIn("avoids fabricating incident chronologies", res["text"])

    def test_direct_answer_intercepts_unverified_attack_query(self):
        """direct_answer must intercept 'how did the php attack in 2026 happen'
        before falling through to the model."""
        ans = direct_answer("how did the php attack in 2026 happen", self.now)
        self.assertIsNotNone(ans)
        self.assertIn("Unverified / Ambiguous Incident Claim", ans)
        self.assertIn("Clarification", ans)

    def test_ambiguous_generic_attack_2026(self):
        """'What happened in the 2026 linux attack?' must also prompt clarification."""
        res = ClaimVerificationEngine.handle_claim("What happened in the 2026 linux attack?")
        self.assertEqual(res["status"], "UNVERIFIED_UNCERTAIN")
        self.assertIn("Linux", res["text"])

    # -------------------------------------------------------------------------
    # 2. Legitimate Cybersecurity Lessons MUST NOT be Blocked
    # -------------------------------------------------------------------------
    def test_legitimate_php_rce_lesson_not_blocked(self):
        """'How does PHP eval() lead to remote code execution?' is a valid lesson and must be NOT_APPLICABLE."""
        res = ClaimVerificationEngine.handle_claim("How does PHP eval() lead to remote code execution?")
        self.assertEqual(res["status"], "NOT_APPLICABLE")

    def test_legitimate_stored_xss_lesson_not_blocked(self):
        """'Explain stored XSS in a user comment section' must be NOT_APPLICABLE."""
        res = ClaimVerificationEngine.handle_claim("Explain stored XSS in a user comment section")
        self.assertEqual(res["status"], "NOT_APPLICABLE")

    def test_legitimate_php_sql_injection_not_blocked(self):
        """'How do I prevent SQL injection in PHP using PDO prepared statements?' must be NOT_APPLICABLE."""
        res = ClaimVerificationEngine.handle_claim("How do I prevent SQL injection in PHP using PDO prepared statements?")
        self.assertEqual(res["status"], "NOT_APPLICABLE")

    def test_legitimate_php_security_best_practices_not_blocked(self):
        """'What are PHP defensive best practices in 2026?' has no incident keyword and must be NOT_APPLICABLE."""
        res = ClaimVerificationEngine.handle_claim("What are PHP defensive best practices in 2026?")
        self.assertEqual(res["status"], "NOT_APPLICABLE")

    # -------------------------------------------------------------------------
    # 3. Answer Screen: PHP Script Execution Fallacy Detection
    # -------------------------------------------------------------------------
    def test_screen_catches_script_tag_php_execution_fallacy(self):
        """Claiming embedding PHP inside a <script> tag causes server-side PHP execution must be flagged."""
        bad_answer = (
            "An attacker embeds PHP code inside an HTML script tag in a stored comment. "
            "When the page is rendered, this causes server-side PHP execution on the server."
        )
        self.assertTrue(php_execution_fallacy(bad_answer))
        sc = screen(bad_answer)
        self.assertIn("php_execution_fallacy", sc["flags"])

    def test_screen_catches_stored_comment_executes_as_server_php(self):
        """Claiming that stored comments execute as PHP on the server on render must be flagged."""
        bad_answer = (
            "The stored comment executes as PHP on the server whenever another user views the profile."
        )
        self.assertTrue(php_execution_fallacy(bad_answer))
        sc = screen(bad_answer)
        self.assertIn("php_execution_fallacy", sc["flags"])

    def test_screen_catches_browser_executes_php(self):
        """Claiming that the client or browser executes PHP code must be flagged."""
        bad_answer = "The victim's web browser executes the PHP script received from the backend."
        self.assertTrue(php_execution_fallacy(bad_answer))
        sc = screen(bad_answer)
        self.assertIn("php_execution_fallacy", sc["flags"])

    def test_screen_catches_fictional_attack_narrative(self):
        """Answers asserting 'In the fictional PHP attack...' must be flagged."""
        bad_answer = "In the fictional PHP attack, an attacker exploited a vulnerability in the code by injecting SQL."
        self.assertTrue(fictional_attack_claim(bad_answer))
        sc = screen(bad_answer)
        self.assertIn("fictional_attack_claim", sc["flags"])

    # -------------------------------------------------------------------------
    # 4. Answer Screen: Correct Technical Explanations MUST NOT be Flagged
    # -------------------------------------------------------------------------
    def test_screen_allows_correct_stored_xss_explanation(self):
        """Explaining that embedding script tags in comments executes JavaScript in the browser (Stored XSS) is correct."""
        good_answer = (
            "When an attacker inputs a `<script>` tag into an unvalidated comment field, "
            "the server stores it as text. When another user views the page, the browser "
            "parses the HTML and executes the JavaScript client-side in the browser. "
            "This is known as Stored Cross-Site Scripting (XSS), not server-side code execution."
        )
        self.assertFalse(php_execution_fallacy(good_answer))
        sc = screen(good_answer, question="Explain stored XSS in comments")
        self.assertNotIn("php_execution_fallacy", sc["flags"])

    def test_screen_allows_correct_php_rce_explanation(self):
        """Explaining that PHP server-side execution requires server evaluation sinks (eval, file include) is correct."""
        good_answer = (
            "Server-side code execution in PHP occurs when untrusted input is passed to an "
            "execution sink such as `eval()`, `assert()`, or when an attacker uploads a `.php` file "
            "to a web-accessible directory. User input echoed into an HTML page does not cause "
            "the server to re-parse or execute PHP code."
        )
        self.assertFalse(php_execution_fallacy(good_answer))
        sc = screen(good_answer, question="How does PHP RCE happen?")
        self.assertNotIn("php_execution_fallacy", sc["flags"])

    def test_screen_allows_negated_fallacy_refutation(self):
        """An explicit refutation ('does not cause server-side PHP execution') must not be falsely flagged."""
        good_answer = (
            "Beware of the misconception: embedding PHP inside an HTML script tag does not cause "
            "server-side PHP execution. PHP code is only executed on the server before the response "
            "is sent to the client."
        )
        self.assertFalse(php_execution_fallacy(good_answer))
        sc = screen(good_answer)
        self.assertNotIn("php_execution_fallacy", sc["flags"])


if __name__ == "__main__":
    unittest.main()

"""Integration and regression test suite for Phase I:
Advanced AI Teaching, Quizzes, Code Teaching, and Supervised Demonstration Routing.
"""
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.supervised import build_plan, resolve_demo_request
from mycyberai.teaching_session import (
    TeachingSessionManager,
    format_code_teaching,
    simplify_progressive,
    teach_code_line_by_line,
)


class TestPhaseITeachingIntegration(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "phase_i_test.sqlite3")
        self.clock_val = 1000.0
        self.manager = TeachingSessionManager(self.db_path, clock=lambda: self.clock_val)

        # Set up test app with isolated temporary database
        self.settings = Settings(database=self.db_path)
        self.app = create_app(settings=self.settings)
        self.client = TestClient(self.app)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_progressive_3layer_simplification(self):
        # 1. Test cataloged concept: permissions
        res = simplify_progressive("file_permissions")
        self.assertIn("keycard system", res["layer1_analogy"])
        self.assertIn("least privilege", res["layer2_rule"])
        self.assertIn("DAC", res["layer3_boundary"])

        # 2. Test cataloged concept: c_compilation
        res_c = simplify_progressive("c_compilation")
        self.assertIn("blueprint", res_c["layer1_analogy"])
        self.assertIn("hardening flags", res_c["layer2_rule"])

        # 3. Test uncataloged fallback concept
        res_generic = simplify_progressive("quantum_cryptography")
        self.assertIn("checkpoint", res_generic["layer1_analogy"])
        self.assertIn("Quantum Cryptography", res_generic["title"])

    def test_line_by_line_code_breakdown(self):
        sample_c = (
            "#include <stdio.h>\n"
            "#include <string.h>\n"
            "int main(int argc, char **argv) {\n"
            "    char buffer[64];\n"
            "    strcpy(buffer, argv[1]);\n"
            "    return 0;\n"
            "}\n"
        )
        breakdown = teach_code_line_by_line(sample_c, language="c")
        self.assertGreaterEqual(len(breakdown), 5)

        # Verify strcpy line flags risk
        strcpy_item = next(b for b in breakdown if "strcpy" in b["code"])
        self.assertIn("CRITICAL RISK", strcpy_item["defensive_significance"])

        # Verify main line checks argv
        main_item = next(b for b in breakdown if "int main" in b["code"])
        self.assertIn("argv", main_item["defensive_significance"])

        # Test markdown formatting
        md = format_code_teaching(breakdown)
        self.assertIn("Line-by-Line Code & Defensive Analysis", md)
        self.assertIn("`strcpy(buffer, argv[1]);`", md)

    def test_conversational_quiz_and_mistake_flow(self):
        session = self.manager.get_or_create_session(user_id=1, surface="web", initial_tool="strings")
        sid = session["session_id"]

        # 1. Learner asks for practice
        turn_q = self.manager.ask(sid, "practice")
        self.assertEqual(turn_q.intent, "quiz_question")
        self.assertIn("Practice Quiz", turn_q.explanation)
        self.assertIn("(a)", turn_q.explanation)

        # 2. Learner submits wrong answer ('c')
        turn_wrong = self.manager.ask(sid, "c")
        self.assertEqual(turn_wrong.intent, "quiz_feedback")
        self.assertIn("Incorrect", turn_wrong.explanation)
        self.assertIn("review drills", turn_wrong.explanation)

        # 3. Verify mistake was added to ledger
        drills = self.manager.get_review_drills(sid)
        self.assertEqual(len(drills), 1)
        self.assertEqual(drills[0]["learner_answer"], "c")

        # 4. Learner starts another quiz and gets it right
        q2 = self.manager.start_quiz(sid, tool_id="strings", level="beginner")
        q2_id = q2["question_id"]
        # Find correct answer
        from mycyberai.lesson_quiz import _find
        q_data = _find("strings", q2_id)
        right_choice = q_data["correct"]

        feedback = self.manager.submit_quiz_answer(sid, q2_id, right_choice)
        self.assertEqual(feedback["outcome"], "correct")

        # 5. Study summary reflects 1 mistake
        summary = self.manager.generate_study_summary(sid)
        self.assertEqual(summary["mistakes_total"], 1)
        self.assertEqual(summary["drills_pending"], 1)

    def test_teaching_api_endpoints(self):
        # 1. Initialize session via API
        resp = self.client.post(
            "/api/teaching/session",
            json={"user_id": 42, "surface": "web", "initial_tool": "strings", "level": "beginner"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        sid = data["session_id"]

        # 2. Ask question via API
        resp_ask = self.client.post(
            "/api/teaching/ask",
            json={"session_id": sid, "question": "What is the purpose of strings?"},
        )
        self.assertEqual(resp_ask.status_code, 200)
        self.assertIn("STRINGS", resp_ask.json()["explanation"])

        # 3. Request progressive simplification via API
        resp_simp = self.client.post(
            "/api/teaching/simplify_progressive",
            json={"topic": "permissions"},
        )
        self.assertEqual(resp_simp.status_code, 200)
        self.assertIn("layer1_analogy", resp_simp.json())
        self.assertIn("layer2_rule", resp_simp.json())

        # 4. Request code explanation via API
        code_str = "char buf[32];\nstrcpy(buf, input);"
        resp_code = self.client.post(
            "/api/teaching/code_explain",
            json={"code": code_str, "language": "c"},
        )
        self.assertEqual(resp_code.status_code, 200)
        self.assertIn("CRITICAL RISK", resp_code.json()["formatted"])

        # 5. Get study summary
        resp_sum = self.client.get(f"/api/teaching/summary/{sid}")
        self.assertEqual(resp_sum.status_code, 200)
        self.assertEqual(resp_sum.json()["session_id"], sid)

    def test_practical_demonstrations_routing_in_chat(self):
        # 1. Direct practical demonstration request
        plan = build_plan("Please demonstrate C compilation")
        self.assertEqual(plan["topic"], "c_compilation")
        self.assertEqual(plan["environment"], "disposable-offline-sandbox-v1")
        self.assertIn("simulated_command_outputs", plan)

        # 2. Firmware struct practical demonstration request
        plan_fw = build_plan("Show me toy firmware struct parsing")
        self.assertEqual(plan_fw["topic"], "toy_firmware_struct")

        # 3. Resolve demo request with conversation history context
        mock_conv = {
            "messages": [
                {"role": "user", "content": "Explain C compilation and building binaries", "status": "complete"},
            ]
        }
        resolved = resolve_demo_request("Please demonstrate this", mock_conv)
        self.assertIn("C compilation", resolved)


if __name__ == "__main__":
    unittest.main()

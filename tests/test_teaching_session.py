"""Unit and workflow tests for the Headless Teaching Session Manager (Milestone H5)."""
import tempfile
import unittest
from pathlib import Path

from mycyberai.teaching_session import TeachingSessionManager


class TestTeachingSessionManager(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "test_teaching.sqlite3")
        self.clock_val = 3000.0
        self.manager = TeachingSessionManager(self.db_path, clock=lambda: self.clock_val)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_session_lifecycle(self):
        session = self.manager.get_or_create_session(user_id=777, surface="telegram", initial_tool="nmap")
        self.assertEqual(session["user_id"], 777)
        self.assertEqual(session["surface"], "telegram")
        self.assertEqual(session["tool_id"], "nmap")
        self.assertEqual(session["level"], "beginner")

        # Re-fetch session
        fetched = self.manager.get_session(session["session_id"])
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched["session_id"], session["session_id"])

        # Change level
        self.manager.set_level(session["session_id"], "intermediate")
        updated = self.manager.get_session(session["session_id"])
        self.assertEqual(updated["level"], "intermediate")

    def test_question_flow_and_followup_detection(self):
        session = self.manager.get_or_create_session(user_id=888, surface="web", initial_tool="strings")
        sid = session["session_id"]

        # Turn 1: Initial question
        turn1 = self.manager.ask(sid, "What does strings do?")
        self.assertEqual(turn1.tool_id, "strings")
        self.assertFalse(turn1.is_follow_up)
        self.assertIn("STRINGS", turn1.explanation)

        # Turn 2: Follow-up question referencing the tool
        turn2 = self.manager.ask(sid, "What does the -n flag do?")
        self.assertTrue(turn2.is_follow_up)
        self.assertIn("STRINGS", turn2.explanation)

    def test_x_x_simplification(self):
        session = self.manager.get_or_create_session(user_id=999, surface="telegram", initial_tool="elf")
        sid = session["session_id"]

        # Initial question
        self.manager.ask(sid, "Explain the ELF binary format")

        # Simplification request
        turn_simple = self.manager.ask(sid, "x.x")
        self.assertTrue(turn_simple.is_simplified)
        self.assertEqual(turn_simple.intent, "simplification")
        self.assertIn("Simplified", turn_simple.explanation)

    def test_mistake_ledger_and_review_drills(self):
        session = self.manager.get_or_create_session(user_id=555, surface="web", initial_tool="permissions")
        sid = session["session_id"]

        # Record a mistake
        m_id = self.manager.record_mistake(
            session_id=sid,
            tool_id="permissions",
            topic="chmod octal",
            question="What permissions does chmod 755 set?",
            learner_answer="Read and write for everyone",
            correct_answer="Read, write, execute for user; read and execute for group and others",
            explanation="7 is rwx (4+2+1), 5 is r-x (4+1).",
        )
        self.assertGreater(m_id, 0)

        # Retrieve pending drills
        drills = self.manager.get_review_drills(sid)
        self.assertEqual(len(drills), 1)
        self.assertEqual(drills[0]["id"], m_id)
        self.assertEqual(drills[0]["topic"], "chmod octal")

        # Generate summary showing pending drill
        summary = self.manager.generate_study_summary(sid)
        self.assertEqual(summary["drills_pending"], 1)
        self.assertEqual(summary["mistakes_total"], 1)

        # Mark drill reviewed
        self.manager.mark_drill_reviewed(m_id)
        drills_remaining = self.manager.get_review_drills(sid)
        self.assertEqual(len(drills_remaining), 0)

        summary_after = self.manager.generate_study_summary(sid)
        self.assertEqual(summary_after["drills_pending"], 0)

    def test_progressive_simplification_all_seven_domains(self):
        """Verifies that all 7 required domains have 3 progressive layers with analogies and rules."""
        from mycyberai.teaching_session import simplify_progressive

        domains = [
            ("Cybersecurity", "Cybersecurity Foundations"),
            ("Linux permissions", "Linux"),
            ("Python secure coding", "Python"),
            ("C memory safety", "C Memory Safety"),
            ("Assembly registers", "Assembly Architecture"),
            ("Networking TCP handshake", "Network Protocols"),
            ("Reverse engineering decompilation", "Reverse Engineering"),
        ]

        for query, expected_fragment in domains:
            res = simplify_progressive(query)
            self.assertIn("title", res)
            self.assertIn("layer1_analogy", res)
            self.assertIn("layer2_rule", res)
            self.assertIn("layer3_boundary", res)
            self.assertGreater(len(res["layer1_analogy"]), 20)
            self.assertGreater(len(res["layer2_rule"]), 20)
            self.assertGreater(len(res["layer3_boundary"]), 20)
            self.assertIn(expected_fragment.lower(), res["title"].lower())

    def test_line_by_line_code_teaching_multilingual(self):
        """Verifies line-by-line pedagogical breakdown for C, Python, Assembly, and Bash."""
        from mycyberai.teaching_session import teach_code_line_by_line, detect_code_language

        # 1. C snippet
        c_code = (
            "#include <stdio.h>\n"
            "int main(int argc, char **argv) {\n"
            "    char buffer[64];\n"
            "    gets(buffer);\n"
            "    printf(buffer);\n"
            "    return 0;\n"
            "}\n"
        )
        self.assertEqual(detect_code_language(c_code), "c")
        c_breakdown = teach_code_line_by_line(c_code, language="c")
        self.assertEqual(len(c_breakdown), 6)
        gets_item = [x for x in c_breakdown if "gets(" in x["code"]][0]
        self.assertIn("CRITICAL", gets_item["defensive_significance"])
        printf_item = [x for x in c_breakdown if "printf(" in x["code"]][0]
        self.assertIn("Format string", printf_item["defensive_significance"])

        # 2. Python snippet
        py_code = (
            "import subprocess\n"
            "import pickle\n"
            "data = pickle.loads(user_payload)\n"
            "subprocess.run(f'ping -c 1 {target}', shell=True)\n"
            "return data\n"
        )
        self.assertEqual(detect_code_language(py_code), "python")
        py_breakdown = teach_code_line_by_line(py_code, language="python")
        self.assertEqual(len(py_breakdown), 5)
        pickle_item = [x for x in py_breakdown if "pickle.loads" in x["code"]][0]
        self.assertIn("Arbitrary code execution", pickle_item["defensive_significance"])
        subproc_item = [x for x in py_breakdown if "shell=True" in x["code"]][0]
        self.assertIn("shell=True", subproc_item["defensive_significance"])

        # 3. Assembly snippet
        asm_code = (
            "push rbp\n"
            "mov rbp, rsp\n"
            "sub rsp, 0x40\n"
            "lea rdi, [rbp - 0x40]\n"
            "call strcpy\n"
            "leave\n"
            "ret\n"
        )
        self.assertEqual(detect_code_language(asm_code), "assembly")
        asm_breakdown = teach_code_line_by_line(asm_code, language="assembly")
        self.assertEqual(len(asm_breakdown), 7)
        ret_item = [x for x in asm_breakdown if "ret" in x["code"]][0]
        self.assertIn("saved RIP on stack", ret_item["defensive_significance"])

        # 4. Bash snippet
        sh_code = (
            "#!/bin/bash\n"
            "set -euo pipefail\n"
            "chmod +s /opt/debug\n"
            "rm -rf \"$TEMP_DIR\"\n"
        )
        self.assertEqual(detect_code_language(sh_code), "bash")
        sh_breakdown = teach_code_line_by_line(sh_code, language="bash")
        self.assertEqual(len(sh_breakdown), 4)
        suid_item = [x for x in sh_breakdown if "chmod +s" in x["code"]][0]
        self.assertIn("privilege escalation", suid_item["defensive_significance"])

    def test_multi_turn_topic_continuity_and_side_questions(self):
        """Tests that side questions do not erase active lesson root topic, and 'continue' resumes lesson."""
        session = self.manager.get_or_create_session(user_id=1234, surface="web", initial_tool="c_memory_safety")
        sid = session["session_id"]

        # Turn 1: User explicitly asks for a lesson
        turn1 = self.manager.ask(sid, "Teach me C memory safety")
        self.assertEqual(turn1.root_topic, "Teach me C memory safety")

        # Turn 2: User asks an unrelated side question
        turn2 = self.manager.ask(sid, "Wait, what does DNS mean?")
        # Root topic must be preserved!
        self.assertEqual(turn2.root_topic, "Teach me C memory safety")
        self.assertIn("Lesson Context", turn2.explanation)
        self.assertIn("Teach me C memory safety", turn2.explanation)

        # Session row in DB must preserve root_topic
        sess_state = self.manager.get_session(sid)
        self.assertEqual(sess_state["root_topic"], "Teach me C memory safety")
        self.assertIn("DNS", sess_state["side_topic"])

        # Turn 3: User says "continue" to return to original lesson
        turn3 = self.manager.ask(sid, "continue")
        self.assertEqual(turn3.intent, "lesson_resumption")
        self.assertEqual(turn3.root_topic, "Teach me C memory safety")
        self.assertIn("Resuming Lesson: Teach me C memory safety", turn3.explanation)

        # Check DB side_topic is cleared
        sess_state2 = self.manager.get_session(sid)
        self.assertIsNone(sess_state2["side_topic"])

    def test_domain_practice_quizzes_and_mistake_review_loop(self):
        """Verifies domain-specific quiz generation, mistake logging, and review drills retrieval."""
        session = self.manager.get_or_create_session(user_id=2345, surface="web", initial_tool="python_security")
        sid = session["session_id"]

        # 1. Start a quiz on python_security
        quiz_data = self.manager.start_quiz(sid, tool_id="python_security")
        self.assertEqual(quiz_data["tool_id"], "python_security")
        self.assertEqual(quiz_data["question_id"], "python-pickle-eval")

        # 2. Submit wrong answer ('b')
        ans_turn = self.manager.ask(sid, "b")
        self.assertEqual(ans_turn.intent, "quiz_feedback")
        self.assertIn("❌ Incorrect", ans_turn.explanation)

        # 3. Check mistake was recorded
        drills = self.manager.get_review_drills(sid)
        self.assertEqual(len(drills), 1)
        self.assertEqual(drills[0]["tool_id"], "python_security")
        self.assertEqual(drills[0]["learner_answer"], "b")

        # 4. Request review drills via ask()
        review_turn = self.manager.ask(sid, "review drills")
        self.assertEqual(review_turn.intent, "review_drills")
        self.assertIn("Targeted Review Drills", review_turn.explanation)
        self.assertIn("Your Previous Answer", review_turn.explanation)

        # 5. Mark reviewed and verify
        self.manager.mark_drill_reviewed(drills[0]["id"])
        self.assertEqual(len(self.manager.get_review_drills(sid)), 0)

        review_empty = self.manager.ask(sid, "review")
        self.assertIn("Zero pending review drills", review_empty.explanation)


if __name__ == "__main__":
    unittest.main()

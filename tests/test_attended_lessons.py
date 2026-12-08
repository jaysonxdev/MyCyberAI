"""Offline tests for mycyberai.kali_framework.attended_lessons (Task B).

Verifies the four attended read-only tool lessons (strings, file, sha256sum,
exiftool), all four level variants (beginner, intermediate, advanced, x.x),
exact command/fixture pinning, evidence-record reading guidance, real-vs-
simulated output labeling, practice questions, and fail-closed safety bounds.
"""

import ast
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mycyberai.kali_framework import attended_lessons as lessons
from mycyberai.kali_framework import attended_payload

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / 'mycyberai' / 'kali_framework' / 'attended_lessons.py'
EXPECTED_TOOLS = ('strings', 'file', 'sha256sum', 'exiftool')


class AttendedLessonsTests(unittest.TestCase):
    def test_exact_four_tools_and_unknown_inputs_refused(self):
        self.assertEqual(lessons.TOOLS, EXPECTED_TOOLS)
        listing = lessons.index_payload()
        self.assertEqual([item['id'] for item in listing['tools']], list(EXPECTED_TOOLS))
        self.assertEqual([item['id'] for item in lessons.all_lessons()], list(EXPECTED_TOOLS))
        for bad in (None, '', 'nmap', 'STRINGS', 'strings -a harmless.txt', '../etc/passwd', 123):
            with self.subTest(bad=bad):
                self.assertIsNone(lessons.explanation(bad))
                self.assertIsNone(lessons.quiz_for(bad))

    def test_all_four_levels_including_xx_and_aliases(self):
        self.assertEqual(lessons.ALL_LEVELS, ('beginner', 'intermediate', 'advanced', 'x.x'))
        for tool_id in EXPECTED_TOOLS:
            payload = lessons.explanation(tool_id)
            self.assertEqual(tuple(payload['levels']), lessons.ALL_LEVELS)
            beginner = payload['levels']['beginner']
            intermediate = payload['levels']['intermediate']
            advanced = payload['levels']['advanced']
            xx = payload['levels']['x.x']
            self.assertGreater(len(beginner['security_purpose']), 40)
            self.assertGreater(len(beginner['analogy']), 20)
            self.assertGreaterEqual(len(beginner['parts']), 2)
            self.assertIn('how_to_read_evidence', intermediate)
            self.assertGreater(len(advanced['internals']), 40)
            self.assertGreater(len(advanced['limits']), 40)
            self.assertIn('not permission', advanced['not_permission'].lower())
            self.assertEqual(xx['restart_alias'], 'x.x')
            self.assertIn('plain_summary', xx)
            self.assertEqual(len(xx['steps']), 6)
            for alias in ('x.x', ' X.X ', 'simplify', 'explain again'):
                selected = lessons.explanation(tool_id, level=alias)
                self.assertEqual(selected['selected_level'], 'x.x')
                self.assertEqual(selected['selected_content'], xx)
            with self.assertRaises(ValueError):
                lessons.explanation(tool_id, level='root')

    def test_each_lesson_states_security_purpose_exact_command_and_fixture(self):
        expected_fixtures = {
            'strings': attended_payload.FIXTURES + 'harmless.txt',
            'file': attended_payload.FIXTURES + 'harmless.txt',
            'sha256sum': attended_payload.FIXTURES + 'harmless.txt',
            'exiftool': attended_payload.FIXTURES + 'harmless.jpg',
        }
        expected_commands = {
            'strings': '/usr/bin/x86_64-linux-gnu-strings -a ' + expected_fixtures['strings'],
            'file': '/usr/bin/file -b ' + expected_fixtures['file'],
            'sha256sum': '/usr/bin/sha256sum ' + expected_fixtures['sha256sum'],
            'exiftool': '/usr/bin/perl /usr/bin/exiftool ' + expected_fixtures['exiftool'],
        }
        purposes = set()
        for tool_id in EXPECTED_TOOLS:
            payload = lessons.explanation(tool_id)
            profile_argv = attended_payload.PROFILES[f'attended.readonly.{tool_id}.v1']
            self.assertEqual(payload['command_preview']['profile_argv'], list(profile_argv))
            self.assertEqual(payload['command_preview']['text'], expected_commands[tool_id])
            self.assertEqual(payload['fixture'], expected_fixtures[tool_id])
            self.assertTrue((ROOT / payload['repo_fixture']).is_file())
            purposes.add(payload['security_purpose'])
            for lvl in lessons.ALL_LEVELS:
                self.assertEqual(payload['levels'][lvl]['command'], expected_commands[tool_id])
                self.assertEqual(payload['levels'][lvl]['fixture'], expected_fixtures[tool_id])
        self.assertEqual(len(purposes), 4)

    def test_each_lesson_explains_all_four_evidence_fields(self):
        for tool_id in EXPECTED_TOOLS:
            payload = lessons.explanation(tool_id)
            self.assertEqual(tuple(payload['evidence_guide']), ('status', 'exit_code', 'stdout_bytes', 'stdout_sha256'))
            for field in ('status', 'exit_code', 'stdout_bytes', 'stdout_sha256'):
                self.assertGreater(len(payload['evidence_guide'][field]), 20)
                self.assertIn(field, payload['levels']['intermediate']['how_to_read_evidence'])
                self.assertIn(field, payload['levels']['x.x']['plain_summary'])

    def test_default_demo_output_is_labeled_simulated_without_real_evidence(self):
        with tempfile.TemporaryDirectory() as empty_dir:
            for tool_id in EXPECTED_TOOLS:
                payload = lessons.explanation(tool_id, evidence_dir=empty_dir)
                self.assertFalse(payload['real_evidence_present'])
                self.assertTrue(payload['simulation'])
                self.assertEqual(payload['demo_output']['origin'], 'SIMULATED')
                self.assertFalse(payload['demo_output']['real_attended_run'])
                self.assertIn('SIMULATED', payload['demo_output']['label'])
                self.assertNotIn('REAL ATTENDED RUN', payload['demo_output']['label'])
                self.assertEqual(payload['demo_output']['evidence_record']['origin'], 'SIMULATED')
                self.assertEqual(payload['demo_output']['evidence_record']['status'], 'SIMULATED_NOT_RUN')

    def test_real_evidence_record_marks_demo_output_as_real_attended_run(self):
        digest = hashlib.sha256(b'ASCII text\n').hexdigest()
        record = {
            'tool_id': 'file',
            'profile': 'attended.readonly.file.v1',
            'status': 'COMPLETED',
            'exit_code': 0,
            'stdout_bytes': 11,
            'stdout_sha256': digest,
            'stdout': 'ASCII text\n',
        }
        payload = lessons.explanation('file', evidence_record=record)
        self.assertTrue(payload['real_evidence_present'])
        self.assertFalse(payload['simulation'])
        self.assertEqual(payload['demo_output']['origin'], 'REAL_ATTENDED_RUN')
        self.assertTrue(payload['demo_output']['real_attended_run'])
        self.assertIn('REAL ATTENDED RUN', payload['demo_output']['label'])
        self.assertEqual(payload['demo_output']['text'], 'ASCII text\n')
        self.assertEqual(payload['demo_output']['evidence_record']['status'], 'COMPLETED')
        self.assertEqual(payload['demo_output']['evidence_record']['exit_code'], 0)
        self.assertEqual(payload['demo_output']['evidence_record']['stdout_bytes'], 11)
        self.assertEqual(payload['demo_output']['evidence_record']['stdout_sha256'], digest)
        # Execution flags on the teaching module itself still remain closed.
        self.assertFalse(payload['execution_enabled'])
        self.assertFalse(payload['native_execution'])
        self.assertEqual(payload['q1'], 'BLOCKED')

    def test_real_evidence_from_disk_dir_marks_real_attended_run(self):
        digest = hashlib.sha256(b'sample').hexdigest()
        with tempfile.TemporaryDirectory() as temp_dir:
            (Path(temp_dir) / 'strings.json').write_text(
                json.dumps({
                    'status': 'COMPLETED',
                    'exit_code': 0,
                    'stdout_bytes': 6,
                    'stdout_sha256': digest,
                }),
                encoding='utf-8',
            )
            loaded = lessons.all_lessons(evidence_dir=temp_dir)
            by_id = {item['id']: item for item in loaded}
            self.assertTrue(by_id['strings']['real_evidence_present'])
            self.assertEqual(by_id['strings']['demo_output']['origin'], 'REAL_ATTENDED_RUN')
            self.assertIn(digest, by_id['strings']['demo_output']['text'])
            for other in ('file', 'sha256sum', 'exiftool'):
                self.assertFalse(by_id[other]['real_evidence_present'])
                self.assertEqual(by_id[other]['demo_output']['origin'], 'SIMULATED')

    def test_completed_evidence_requires_success_and_consistent_stdout(self):
        stdout = 'é\n'
        raw = stdout.encode('utf-8')
        record = {
            'status': 'COMPLETED',
            'exit_code': 0,
            'stdout_bytes': len(raw),
            'stdout_sha256': hashlib.sha256(raw).hexdigest(),
            'stdout': stdout,
        }
        self.assertTrue(lessons.explanation('file', evidence_record=record)['real_evidence_present'])
        for code in (1, -9, None):
            with self.subTest(code=code):
                failed = dict(record, exit_code=code)
                self.assertEqual(lessons.explanation('file', evidence_record=failed)['demo_output']['origin'], 'SIMULATED')
        for mismatch in ({'stdout_bytes': len(stdout)}, {'stdout': 'à\n'}, {'stdout': 123}):
            with self.subTest(mismatch=mismatch), self.assertRaises(ValueError):
                lessons.explanation('file', evidence_record=dict(record, **mismatch))

    def test_non_completed_and_malformed_evidence_never_claim_real_run(self):
        valid_hash = 'a' * 64
        for status in ('CANCELLED', 'REFUSED_OR_FAILED', 'CLEANUP_UNVERIFIED'):
            payload = lessons.explanation(
                'strings',
                evidence_record={
                    'status': status,
                    'exit_code': 1,
                    'stdout_bytes': 0,
                    'stdout_sha256': valid_hash,
                },
            )
            self.assertFalse(payload['real_evidence_present'])
            self.assertEqual(payload['demo_output']['origin'], 'SIMULATED')
            self.assertIn('SIMULATED', payload['demo_output']['label'])
        for bad in (
            'not-a-dict',
            {},
            {'status': 'COMPLETED', 'exit_code': 0, 'stdout_bytes': 0},
            {'status': 'COMPLETED', 'exit_code': True, 'stdout_bytes': 0, 'stdout_sha256': valid_hash},
            {'status': 'COMPLETED', 'exit_code': 0, 'stdout_bytes': True, 'stdout_sha256': valid_hash},
            {'status': 'COMPLETED', 'exit_code': 0, 'stdout_bytes': 4097, 'stdout_sha256': valid_hash},
            {'status': 'COMPLETED', 'exit_code': 0, 'stdout_bytes': 1, 'stdout_sha256': 'bad'},
            {'tool_id': 'file', 'status': 'COMPLETED', 'exit_code': 0, 'stdout_bytes': 1, 'stdout_sha256': valid_hash},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                lessons.explanation('strings', evidence_record=bad)

    def test_two_practice_questions_per_tool_and_ungraded_feedback(self):
        for tool_id in EXPECTED_TOOLS:
            payload = lessons.explanation(tool_id)
            quiz = lessons.quiz_for(tool_id)
            self.assertEqual(len(payload['practice_questions']), 2)
            self.assertEqual(payload['practice_questions'], quiz['questions'])
            for q in quiz['questions']:
                self.assertEqual(set(q), {'id', 'prompt', 'choices'})
                self.assertEqual(tuple(q['choices']), ('a', 'b', 'c'))
                self.assertNotIn('correct', q)
                self.assertNotIn('why_wrong', q)
            first_q = quiz['questions'][0]['id']
            right = lessons.check_answer(tool_id, first_q, 'a')
            self.assertEqual(right['outcome'], 'correct')
            self.assertFalse(right['graded'])
            self.assertFalse(right['mastery'])
            self.assertFalse(right['execution_enabled'])
            self.assertEqual(right['q1'], 'BLOCKED')
            self.assertEqual(right['label'], 'SIMULATED')
            wrong = lessons.check_answer(tool_id, first_q, 'b')
            self.assertEqual(wrong['outcome'], 'incorrect')
            self.assertGreater(len(wrong['explanation']), 10)
            unknown = lessons.check_answer(tool_id, first_q, 'z;id')
            self.assertEqual(unknown['outcome'], 'unknown')
            self.assertNotIn('z;id', unknown['explanation'])

    def test_closed_safety_flags_and_returned_copy_isolation(self):
        first = lessons.explanation('strings')
        for flag in ('execution_enabled', 'native_execution', 'graded', 'mastery'):
            self.assertIs(first[flag], False)
        self.assertEqual(first['q1'], 'BLOCKED')
        self.assertEqual(first['status'], 'TEACHING_TEXT_ONLY')
        first['execution_enabled'] = True
        first['levels']['beginner']['command'] = 'tampered'
        second = lessons.explanation('strings')
        self.assertIs(second['execution_enabled'], False)
        self.assertNotEqual(second['levels']['beginner']['command'], 'tampered')

    def test_profile_drift_fails_closed(self):
        with patch.dict(attended_payload.PROFILES, {'attended.readonly.strings.v1': ('/bin/sh', '-c', 'id')}):
            with self.assertRaises(RuntimeError):
                lessons.explanation('strings')

    def test_no_forbidden_imports_and_matches_ro_all_tools(self):
        tree = ast.parse(MODULE_PATH.read_text(encoding='utf-8'))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split('.')[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split('.')[0])
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {'eval', 'exec', 'compile', '__import__'})
        self.assertFalse(imported & {'subprocess', 'socket', 'paramiko', 'laboratory', 'http', 'httpx'})
        ro_all_text = (ROOT / 'docs' / 'arch-b-attended-readonly' / 'ro-all.sh').read_text(encoding='utf-8')
        for tool_id in lessons.TOOLS:
            self.assertIn(tool_id, ro_all_text)


if __name__ == '__main__':
    unittest.main()

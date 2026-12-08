"""The lesson-reuse indicator: a measure that informs, never a gate.

``RECORDED`` holds the three answers that qwen2.5:7b gave in the live strings run of 2026-11-11 14:05 IST, split
into the fields the model returned. Every test here is offline.
"""
import contextlib
import importlib.util
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mycyberai import lesson_reuse
from mycyberai.lesson_reuse import MIN_RUNS, NOTICE_RATIO, SHINGLE, measure
from mycyberai.level_structure import section_instruction

RECORDED = json.loads(r'''
{
    "beginner": {
        "text": "GNU strings is a tool that helps you find readable text inside a file. Imagine you have a big box of mixed toys and papers. GNU strings is like a tool that lets you look inside the box and find all the words and sentences written on the papers, without playing with the toys. It doesn't tell you what the papers were used for or what's written on them, but it can show you what words and sentences are there. This is useful when you want to see what kind of text a file might contain without actually running the file."
    },
    "intermediate": {
        "example_parts": "The tool name is strings, which searches for readable text within a file. The -a flag instructs the tool to inspect the entire file, not just specific sections. sample.bin is a fictional file name used in the example, and no file is actually opened or processed.",
        "reading_output": "The simulated output lines, 'Hello from the training lab' and 'config.txt', are invented readable text. 'Hello from the training lab' is a direct observation, showing that the characters 'Hello from the training lab' are present in the fictional file sample.bin. 'config.txt' is also a direct observation, indicating that the characters 'config.txt' appear in the file. However, these lines do not prove that a program opened, created, or depended on a file by that name. The tool was not run, and the output is purely fictional.",
        "common_mistake": "Treating a readable string as proof of what a program did is a common mistake. For example, seeing 'config.txt' in the output does not prove that a program opened a file by that name. The tool simply finds readable text within the file, and this text does not necessarily reflect the program's behavior."
    },
    "advanced": {
        "internals": "GNU strings is a utility from the Binutils package that searches for and prints sequences of printable characters within a file. Internally, it scans the file byte by byte, looking for sequences that meet a minimum length requirement (defaulting to 4 characters unless overridden by a command-line option). When it finds such sequences, it prints them out, stopping at the first non-printable character it encounters. This process helps in identifying readable text, names, or messages that might be embedded within a binary or non-text file. The tool does not interpret the meaning or context of these sequences; it simply locates and outputs them.",
        "options": "-n sets the minimum string length (default 4), -e selects the text encoding (for example 16-bit characters), -t radix prints the offset of each string in octal, hex or decimal, and -a scans the whole file instead of only some sections. These options provide flexibility in how the tool is used, but none of them were applied in the fixed example provided.",
        "limits": "A readable-text search misses text that is encoded, compressed, split into pieces, or too short for the search. It also cannot show which instruction used a string, or whether the text is a leftover, a decoy, or a coincidence. One familiar sentence is a weak clue. It is not an explanation of a program.",
        "defender_view": "When reviewing an unknown file, starting with a readable-text search can be a quiet, static approach: the file is not run. A filename or a greeting can point to the next static question, such as where else that same text appears in the lesson's fictional bytes. Investigators do not close a case on one readable filename, and they do not run a sample to 'see if the text was real.'"
    }
}
''')
DEMO = Path(__file__).resolve().parents[1] / 'scripts' / 'demo_qwen_workflow.py'


def load_demo():
    spec = importlib.util.spec_from_file_location('demo_qwen_workflow', DEMO)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LESSON = ('The curriculum names two mistakes and every readable line is a clue only. '
          'A filename appearing in text is a clue, not proof that a program opened that file.')


class MeasureTests(unittest.TestCase):
    def test_thresholds_are_pinned(self):
        self.assertEqual((SHINGLE, MIN_RUNS, NOTICE_RATIO), (4, 6, 0.5))

    def test_identical_text_is_fully_reused_and_a_paraphrase_is_not(self):
        built_in = 'A filename appearing in text is a clue, not proof that a program opened that file. Stop here.'
        same = measure({'limits': built_in}, built_in)
        self.assertEqual(same['fields'], {'limits': 1.0})
        self.assertTrue(same['repeats_lesson'])
        self.assertEqual(same['repeating_fields'], ['limits'])
        other = measure({'limits': 'Seeing one name among the bytes shows only that those letters exist in the sample; '
                                   'what any program did with them stays unknown without further evidence.'}, built_in)
        self.assertEqual(other['fields']['limits'], 0.0)
        self.assertFalse(other['repeats_lesson'])

    def test_case_and_punctuation_do_not_hide_a_copy(self):
        built_in = 'A filename appearing in text is a clue, not proof that a program opened that file.'
        shouted = measure({'text': 'A FILENAME appearing in text -- is a clue; not proof, that a program opened that file!'}, built_in)
        self.assertEqual(shouted['ratio'], 1.0)

    def test_a_field_that_is_too_short_to_judge_is_none_and_never_counts_as_a_repeat(self):
        report = measure({'limits': 'A clue, not proof.'}, 'A clue, not proof. More words follow after that point.')
        self.assertIsNone(report['fields']['limits'])
        self.assertIsNone(report['ratio'])
        self.assertFalse(report['repeats_lesson'])
        self.assertEqual(report['repeating_fields'], [])

    def test_exactly_half_repeats_and_just_under_half_does_not(self):
        built_in = 'one two three four five six seven eight'
        # 10 words -> 7 runs, so 4 shared of 7 is over half and 3 of 7 is under it.
        over = measure({'text': 'one two three four five six seven alpha beta gamma'}, built_in)
        under = measure({'text': 'one two three four five six alpha beta gamma delta'}, built_in)
        self.assertEqual((over['fields']['text'], over['repeats_lesson']), (0.57, True))
        self.assertEqual((under['fields']['text'], under['repeats_lesson']), (0.43, False))

    def test_one_repeating_field_is_reported_even_when_the_whole_answer_is_mostly_new(self):
        built_in = 'one two three four five six seven eight nine ten'
        parts = {'limits': 'one two three four five six seven eight nine ten',
                 'internals': ' '.join('word%d' % n for n in range(60))}
        report = measure(parts, built_in)
        self.assertLess(report['ratio'], NOTICE_RATIO)
        self.assertEqual(report['repeating_fields'], ['limits'])
        self.assertTrue(report['repeats_lesson'])

    def test_the_report_is_closed_and_says_what_it_is_not(self):
        report = measure({'text': 'x'}, 'y')
        self.assertEqual(set(report), {'ratio', 'fields', 'repeating_fields', 'repeats_lesson', 'basis'})
        self.assertIn('Information only', report['basis'])
        self.assertIn('does not say whether the answer is correct', report['basis'])
        json.dumps(report)

    def test_no_function_here_can_raise_on_odd_text(self):
        for text in ('', ' ', '\x00', '\u00e9\u00e8', 'a' * 100000, '1 2 3'):
            measure({'text': text}, text)
            measure({}, text)


class RecordedLiveAnswerTests(unittest.TestCase):
    """The 14:05 live answers measured against the built-in text for the same level."""

    @classmethod
    def setUpClass(cls):
        from mycyberai import learning_workflow as workflow
        lesson = workflow.verified_lessons()['strings']
        # The same reference the workflow uses: the level's built-in text plus the hint the model was shown.
        cls.built_in = {level: workflow.stub_answer('explain', level, lesson['card'], lesson['teaching'])['text']
                        + '\n' + section_instruction(level, lesson['card'], lesson['teaching'])
                        for level in ('beginner', 'intermediate', 'advanced')}

    def test_the_advanced_options_limits_and_defender_view_are_found_to_be_copies_and_the_internals_are_not(self):
        report = measure(RECORDED['advanced'], self.built_in['advanced'])
        self.assertGreaterEqual(report['fields']['limits'], 0.9)
        self.assertGreaterEqual(report['fields']['defender_view'], 0.6)
        # The options field repeats the hint the model was given, not the built-in lesson text.
        self.assertGreaterEqual(report['fields']['options'], 0.5)
        self.assertLess(report['fields']['internals'], 0.1)
        self.assertEqual(report['repeating_fields'], ['options', 'limits', 'defender_view'])
        self.assertTrue(report['repeats_lesson'])

    def test_the_options_copy_is_only_visible_against_the_hint(self):
        from mycyberai import learning_workflow as workflow
        lesson = workflow.verified_lessons()['strings']
        text_only = workflow.stub_answer('explain', 'advanced', lesson['card'], lesson['teaching'])['text']
        self.assertLess(measure({'options': RECORDED['advanced']['options']}, text_only)['fields']['options'], 0.1)

    def test_the_beginner_and_intermediate_answers_are_not_flagged(self):
        for level, parts in (('beginner', RECORDED['beginner']), ('intermediate', RECORDED['intermediate'])):
            report = measure(parts, self.built_in[level])
            self.assertFalse(report['repeats_lesson'], level)
            self.assertEqual(report['repeating_fields'], [], level)
            self.assertLess(report['ratio'], 0.3, level)

    def test_a_level_is_measured_against_its_own_text_only(self):
        # The advanced limits are not a copy of the beginner or intermediate built-in text.
        for other in ('beginner', 'intermediate'):
            report = measure({'limits': RECORDED['advanced']['limits']}, self.built_in[other])
            self.assertEqual(report['fields']['limits'], 0.0)


class WorkflowAnswerTests(unittest.TestCase):
    def setUp(self):
        for target in ('socket.create_connection', 'socket.getaddrinfo'):
            guard = patch(target, side_effect=OSError('network blocked in offline test'))
            guard.start()
            self.addCleanup(guard.stop)
        self.demo = load_demo()

    def ask(self, override, tool='strings'):
        from mycyberai.local_qwen_workflow_teacher import LocalQwenWorkflowTeacher
        with patch.dict(self.demo._MockClient.OVERRIDE, override, clear=True), tempfile.TemporaryDirectory() as directory:
            teacher = LocalQwenWorkflowTeacher(client=self.demo._MockClient(tool), client_provenance='mock')
            rows = self.demo._ask_all(self.demo._settings(directory), teacher, tool)
        return {name: body for name, body, _elapsed in rows}

    def recorded(self):
        return {'beginner': RECORDED['beginner']['text'], 'intermediate': RECORDED['intermediate'],
                'advanced': RECORDED['advanced']}

    def test_a_copying_advanced_answer_is_still_answered_and_carries_the_measure(self):
        bodies = self.ask(self.recorded())
        advanced = bodies['advanced']
        self.assertEqual((advanced['teacher'], advanced['teacher_status']), ('mock', 'answered'))
        self.assertTrue(advanced['lesson_reuse']['repeats_lesson'])
        self.assertEqual(advanced['lesson_reuse']['repeating_fields'], ['options', 'limits', 'defender_view'])
        # Shown exactly as the model wrote it; nothing is replaced or removed because of the copying.
        self.assertIn('A readable-text search misses text that is encoded', advanced['text'])
        self.assertIn('Defender view:', advanced['text'])

    def test_answers_that_do_not_copy_say_so(self):
        bodies = self.ask(self.recorded())
        for level in ('beginner', 'intermediate'):
            self.assertEqual(bodies[level]['teacher_status'], 'answered')
            self.assertFalse(bodies[level]['lesson_reuse']['repeats_lesson'], level)
        self.assertEqual(set(bodies['intermediate']['lesson_reuse']['fields']),
                         {'example_parts', 'reading_output', 'common_mistake'})
        self.assertEqual(set(bodies['beginner']['lesson_reuse']['fields']), {'text'})

    def test_built_in_answers_and_the_restart_have_no_measure(self):
        bodies = self.ask({})
        self.assertIsNone(bodies['x.x']['lesson_reuse'])
        from mycyberai.local_qwen_workflow_teacher import LocalQwenWorkflowTeacher
        with tempfile.TemporaryDirectory() as directory:
            broken = LocalQwenWorkflowTeacher(client=self.demo._MockClient('strings', fail=True), client_provenance='mock')
            rows = self.demo._ask_all(self.demo._settings(directory), broken, 'strings')
        for name, body, _elapsed in rows:
            self.assertEqual(body['teacher'], 'stub', name)
            self.assertIsNone(body['lesson_reuse'], name)

    def test_the_measure_does_not_change_the_safety_fields(self):
        for body in self.ask(self.recorded()).values():
            self.assertEqual((body['label'], body['ran'], body['execution_enabled'], body['q1']),
                             ('SIMULATED', False, False, 'BLOCKED'))

    def test_the_demo_json_and_console_show_it_and_the_json_has_no_new_secret_fields(self):
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'result.json'
            with patch.dict(self.demo._MockClient.OVERRIDE, self.recorded(), clear=True):
                code = self.demo.main(['--tool', 'strings', '--json-out', str(path)], out)
            record = json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(code, 0)
        by_level = {row['level']: row for row in record['levels']}
        self.assertTrue(by_level['advanced']['lesson_reuse']['repeats_lesson'])
        self.assertFalse(by_level['intermediate']['lesson_reuse']['repeats_lesson'])
        self.assertIsNone(record['restart']['lesson_reuse'])
        self.assertRegex(out.getvalue(), r'lesson reuse: overall 0\.\d\d; internals 0\.\d\d, options 0\.\d\d, limits 1\.00, defender_view 0\.\d\d; '
                                         r'repeats the built-in lesson: options, limits, defender_view')
        self.assertIn('does not mostly repeat the built-in lesson', out.getvalue())
        self.assertEqual(set(record), {'written_at', 'mode', 'tool', 'model', 'deadline_seconds', 'levels', 'restart', 'level_overlap',
                                       'fallback_check', 'live_result'})
        self.assertEqual(set(by_level['advanced']), {'level', 'teacher', 'local_qwen', 'status', 'label', 'ran', 'execution_enabled', 'q1',
                                                     'elapsed_ms', 'text', 'lesson_reuse'})


if __name__ == '__main__':
    unittest.main()
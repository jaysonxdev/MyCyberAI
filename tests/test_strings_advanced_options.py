"""The built-in advanced `strings` text covers -n, -e and -t, checked against the GNU strings manual.

Manual: https://sourceware.org/binutils/docs/binutils/strings.html (read on 2026-11-11). MANUAL_FACTS below
restates what that page says about the three options, so a later edit of the lesson text cannot drift from it
without a test failing. No network is used; the page is not stored in the repository.
"""
import unittest

from mycyberai.curriculum_explanations import STUDY_POINT_ORDER, explanation
from mycyberai.learning_workflow import stub_answer, verified_lessons
from mycyberai.level_structure import ADVANCED_OPTIONS, missing_markers
from mycyberai.workflow_teacher_response import overclaims_capability, unsupported_execution_claim

URL = 'https://sourceware.org/binutils/docs/binutils/strings.html'
# (what the manual says, a phrase the lesson text must contain for it)
MANUAL_FACTS = (
    ('-n min-len: minimum length of a sequence', '-n followed by a number sets the minimum length'),
    ('default minimum length is 4', 'the manual default is 4'),
    ('-e: s = single 7-bit bytes, the default', 's is single 7-bit bytes (the default)'),
    ('-e: S = single 8-bit bytes', 'S is single 8-bit bytes'),
    ('-e: b and l are 16-bit big and little endian', 'b and l are 16-bit big-endian and little-endian'),
    ('-e: B and L are 32-bit', 'B and L are 32-bit'),
    ('-e is useful for wide character strings such as UTF-16', 'wide-character strings, such as UTF-16'),
    ('-t radix prints the offset before each string', '-t followed by a letter prints the offset within the file before each string'),
    ('-t radixes o, x, d', 'octal (o), hexadecimal (x) or decimal (d)'),
)
LESSON = verified_lessons()['strings']
ADVANCED = LESSON['teaching']['levels']['advanced']


class StringsAdvancedOptionsTests(unittest.TestCase):
    def test_the_advanced_level_states_each_manual_fact(self):
        text = ADVANCED['options']
        for fact, phrase in MANUAL_FACTS:
            self.assertIn(phrase, text, fact)

    def test_the_options_are_general_facts_not_part_of_the_example_and_nothing_ran(self):
        text = ADVANCED['options']
        self.assertIn('this fixed example does not use', text)
        self.assertIn('nothing was run here', text)
        self.assertFalse(unsupported_execution_claim(text))
        self.assertFalse(overclaims_capability(text))
        self.assertNotIn('strings -n', text)  # no new command is offered
        self.assertNotIn('sample.bin', text)
        self.assertEqual(LESSON['card']['command_preview']['text'], 'strings -a sample.bin')

    def test_only_strings_has_the_new_field_and_the_other_levels_are_unchanged(self):
        for tool_id, lesson in verified_lessons().items():
            levels = lesson['teaching']['levels']
            self.assertEqual('options' in levels['advanced'], tool_id == 'strings', tool_id)
            self.assertEqual(set(levels['beginner']) & {'options'}, set())
            self.assertEqual(set(levels['intermediate']) & {'options'}, set())

    def test_the_built_in_advanced_answer_shows_the_options_before_the_limits_and_keeps_the_safety_statements(self):
        body = stub_answer('Explain', 'advanced', LESSON['card'], LESSON['teaching'])
        ids = [section['id'] for section in body['sections']]
        self.assertLess(ids.index('options'), ids.index('limits'))
        text = body['text']
        for needle in ('-n followed by a number', '-e followed by a letter', '-t followed by a letter'):
            self.assertIn(needle, text)
        for statement in ('SIMULATED EXAMPLE - not executed', 'The tool was not started', 'Q1 remains BLOCKED',
                          'not permission to run GNU strings against a real system'):
            self.assertIn(statement, text)
        self.assertEqual((body['label'], body['ran'], body['execution_enabled'], body['q1']),
                         ('SIMULATED', False, False, 'BLOCKED'))

    def test_other_tools_advanced_answers_have_no_options_section(self):
        for tool_id, lesson in verified_lessons().items():
            if tool_id == 'strings':
                continue
            body = stub_answer('Explain', 'advanced', lesson['card'], lesson['teaching'])
            self.assertNotIn('options', [section['id'] for section in body['sections']], tool_id)

    def test_the_fourteen_study_points_are_intact_and_cite_the_manual_for_the_options(self):
        payload = explanation('strings')
        points = payload['study_points']
        self.assertEqual([point['id'] for point in points], [point_id for point_id, _title in STUDY_POINT_ORDER])
        by_id = {point['id']: point['text'] for point in points}
        self.assertIn(URL, by_id['sources'])
        self.assertIn('2026-11-11', by_id['sources'])
        self.assertIn('2026-11-09', by_id['sources'])
        for option in ('-n (minimum length)', '-e (encoding letters s, S, b, l, B, L)', '-t (offset radix o, x, d)'):
            self.assertIn(option, by_id['sources'])
        for option in ('-n for the minimum length', '-e for the character encoding', '-t for the offset radix'):
            self.assertIn(option, by_id['syntax_and_flags'])
        for point in points:
            self.assertIn('strings -a sample.bin', point['text'])
            self.assertIn('The tool was not started.', point['text'])

    def test_the_prompt_hint_matches_the_manual_and_a_manual_style_answer_passes_the_options_check(self):
        hint, groups = ADVANCED_OPTIONS['strings']
        self.assertIn('-n sets the minimum string length (default 4)', hint)
        self.assertIn('-t radix prints the offset', hint)
        self.assertIn('octal, hex or decimal', hint)
        self.assertEqual(len(groups), 6)
        answer = ('Internals:\n' + 'strings scans the bytes of a file and prints runs of printable characters that reach a minimum length. ' * 2 +
                  '\nOptions beyond the example:\nGeneral facts, not part of the fixed example and not run here: -t o prints the offset '
                  'in octal and -e l looks for 16-bit little-endian text such as UTF-16.\n'
                  'Limits:\n' + ADVANCED['limits'] + '\nDefender view:\n' + ADVANCED['defensive_context'])
        self.assertEqual(missing_markers('advanced', answer, LESSON['card'], LESSON['teaching']), [])


if __name__ == '__main__':
    unittest.main()
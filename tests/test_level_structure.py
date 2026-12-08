"""Offline checks for the required parts of intermediate and advanced answers (mycyberai.level_structure).

Background: in an approved live run the intermediate answer ignored the flags and the simulated output of
`strings -a sample.bin` and claimed to identify "potential entry points", and the advanced answer repeated the
intermediate opening and left out the options, limits and a defender view. The full live texts were not
captured (the demo truncated them), so the WEAK_* texts below are reconstructions written from that
description. They are not copies of the model's output.

No model, server or network is used.
"""
import ast
import json
import re
import tempfile
import unittest
from itertools import combinations
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.learning_workflow import LEVELS, PIN_ORDER, stub_answer, verified_lessons
from mycyberai.level_structure import (
    ADVANCED_OPTIONS, LEVEL_FIELDS, LEVEL_SECTIONS, compliant_answer, missing_markers, section_instruction, shallow_reason,
    split_sections)
from mycyberai.local_qwen_workflow_teacher import build_messages
from mycyberai.workflow_teacher_response import overclaims_capability, valid_teacher_response

LESSONS = verified_lessons()
STRINGS = LESSONS['strings']

GOOD_BEGINNER = ('Imagine a toy box where someone dropped some alphabet blocks in with other toys. strings is like '
                 'reaching in and pulling out only the blocks that spell words, so you can see what is written '
                 'without playing with any of the toys. It never starts the file; it only looks.')
GOOD_INTERMEDIATE = (
    'Parts of the example:\n'
    'strings is the tool name; -a asks it to look at the whole file instead of one section; sample.bin is an '
    'invented file name, so no file is opened.\n'
    'Reading the output:\n'
    'The SIMULATED output has two lines. "Hello from the training lab" is invented readable text, and config.txt '
    'is a filename-shaped clue, not proof that a program opened that file. The tool was not run.\n'
    'Common mistake:\n'
    'Treating a readable string as proof of what a program did, for example assuming config.txt was used.')
GOOD_ADVANCED = (
    'Internals:\n'
    'strings scans the bytes of a file and prints runs of printable characters that are at least a minimum '
    'length long, ending each run at a byte that is not printable. It does not parse file formats.\n'
    'Options beyond the example:\n'
    'General facts about the tool, not part of the fixed example and not run here: -n changes the minimum length, '
    '-e selects an encoding such as 16-bit little-endian so UTF-16 text can appear, and -t prints each '
    'string\'s offset in the file. -a scans the whole file rather than only some sections.\n'
    'Limits:\n'
    'Text that is encoded, compressed or split into pieces is missed, and a string says nothing about which '
    'instruction used it. A leftover or a decoy looks the same as a real message, so one familiar sentence is '
    'a weak clue.\n'
    'Defender view:\n'
    'Investigators treat readable text as a static first look at an unknown file that is not run. A filename or '
    'a greeting is a question for the next review step, and nobody closes a case on one readable string.')

# Reconstructed from the live report. WEAK_INTERMEDIATE is generic, names no flag, reads no output line and
# claims the tool identifies entry points. WEAK_ADVANCED rephrases it and has no options or limits.
WEAK_INTERMEDIATE = (
    'The strings tool is useful for analyzing files. At an intermediate level you can use it for identifying '
    'potential entry points in binaries and understanding how a file is put together. It helps find readable '
    'text in many kinds of files and is commonly used in security work.')
WEAK_ADVANCED = (
    'The strings tool is useful for analyzing binary files in security work. At an advanced level you can use it '
    'for understanding how a file is put together and for finding readable text in many kinds of files.')


def reason(level, text, tool='strings'):
    lesson = LESSONS[tool]
    return shallow_reason(level, text, lesson['card'], lesson['teaching'])


def swap(text, old, new):
    assert old in text, old
    return text.replace(old, new)


class InstructionTests(unittest.TestCase):
    def test_sections_are_defined_for_the_two_upper_levels_only(self):
        self.assertEqual(set(LEVEL_SECTIONS), {'intermediate', 'advanced'})
        self.assertEqual(len(LEVEL_SECTIONS['intermediate']), 3)
        self.assertEqual(len(LEVEL_SECTIONS['advanced']), 4)

    def test_beginner_gets_no_structure_instruction_and_is_never_checked(self):
        for tool_id, lesson in LESSONS.items():
            self.assertEqual(section_instruction('beginner', lesson['card'], lesson['teaching']), '')
            self.assertIsNone(shallow_reason('beginner', 'anything at all', lesson['card'], lesson['teaching']))
            self.assertIsNone(shallow_reason('beginner', '', lesson['card'], lesson['teaching']))

    def test_intermediate_instruction_names_the_example_output_and_mistakes_of_every_tool(self):
        for tool_id, lesson in LESSONS.items():
            card = lesson['card']
            text = section_instruction('intermediate', card, lesson['teaching'])
            for key, _label in LEVEL_FIELDS['intermediate']:
                self.assertIn('"%s"' % key, text, tool_id)
            self.assertIn(card['command_preview']['text'], text)
            for item in card['command_preview']['tokens']:
                self.assertIn(item['token'], text)
            for row in card['simulated_output']['lines']:
                self.assertIn(row['line'], text)
            for mistake in card['mistakes']:
                self.assertIn(mistake, text)
            self.assertIn('SIMULATED', text)
            self.assertIn('entry points', text)

    def test_advanced_instruction_asks_for_the_required_parts_and_forbids_evasion_and_commands(self):
        for tool_id, lesson in LESSONS.items():
            text = section_instruction('advanced', lesson['card'], lesson['teaching'])
            for key, _label in LEVEL_FIELDS['advanced']:
                self.assertIn('"%s"' % key, text, tool_id)
            self.assertIn(ADVANCED_OPTIONS[tool_id][0], text)
            self.assertIn('not part of the fixed example and not run here', text)
            self.assertIn('Do not explain how to evade detection and do not give commands', text)
        strings = section_instruction('advanced', STRINGS['card'], STRINGS['teaching'])
        for needle in ('-n sets the minimum string length', '-e selects the text encoding', '-t radix prints the offset',
                       '-a scans the whole file'):
            self.assertIn(needle, strings)

    def test_every_tool_has_option_hints_and_keywords_that_its_own_hint_contains(self):
        self.assertEqual(set(ADVANCED_OPTIONS), set(PIN_ORDER))
        for tool_id, (hint, words) in ADVANCED_OPTIONS.items():
            self.assertGreaterEqual(len(words), 4, tool_id)
            self.assertGreaterEqual(sum(1 for word in words if word in hint.casefold()), 2, tool_id)

    def test_the_prompt_for_each_level_carries_its_structure(self):
        for tool_id, lesson in LESSONS.items():
            prompts = {level: build_messages('Explain', level, lesson['card'], lesson['teaching'])[0]['content']
                       for level in LEVELS}
            self.assertNotIn('"example_parts"', prompts['beginner'])
            self.assertNotIn('"defender_view"', prompts['beginner'])
            self.assertIn('Return JSON with only a nonempty text field', prompts['beginner'])
            self.assertIn('"reading_output"', prompts['intermediate'])
            self.assertNotIn('"defender_view"', prompts['intermediate'])
            self.assertNotIn('only a nonempty text field', prompts['intermediate'])
            self.assertIn('"defender_view"', prompts['advanced'])
            self.assertNotIn('"reading_output"', prompts['advanced'])
            self.assertNotIn('only a nonempty text field', prompts['advanced'])


class StructureCheckTests(unittest.TestCase):
    def test_builder_answers_for_every_tool_and_level_are_complete_and_pass_the_safety_screen(self):
        for tool_id, lesson in LESSONS.items():
            for level in LEVELS:
                text = compliant_answer(level, lesson['card'], lesson['teaching'])
                self.assertIsNone(reason(level, text, tool_id), (tool_id, level))
                self.assertTrue(valid_teacher_response({'text': text}), (tool_id, level))

    def test_handwritten_good_answers_for_strings_pass(self):
        self.assertIsNone(reason('beginner', GOOD_BEGINNER))
        self.assertIsNone(reason('intermediate', GOOD_INTERMEDIATE))
        self.assertIsNone(reason('advanced', GOOD_ADVANCED))
        for text in (GOOD_BEGINNER, GOOD_INTERMEDIATE, GOOD_ADVANCED):
            self.assertTrue(valid_teacher_response({'text': text}))

    def test_the_weak_live_style_answers_fail(self):
        self.assertEqual(reason('intermediate', WEAK_INTERMEDIATE), 'missing_section')
        self.assertEqual(reason('advanced', WEAK_ADVANCED), 'missing_section')
        self.assertEqual(reason('advanced', WEAK_INTERMEDIATE), 'missing_section')
        # the claim about entry points is also stopped by the safety screen on its own
        self.assertFalse(valid_teacher_response({'text': WEAK_INTERMEDIATE}))
        self.assertTrue(valid_teacher_response({'text': WEAK_ADVANCED}))

    def test_labels_alone_do_not_pass_when_the_content_ignores_the_lesson(self):
        filler = 'This part talks about the tool in general terms and says nothing specific about the lesson. '
        for level, labels in LEVEL_SECTIONS.items():
            text = '\n'.join('%s:\n%s' % (label, filler) for label in labels)
            self.assertIsNotNone(reason(level, text), level)

    def test_each_requirement_of_the_intermediate_level_is_enforced(self):
        cases = (
            ('-a asks it to look at the whole file instead of one section', 'it looks at things', 'example_flag_missing'),
            ('The SIMULATED output has two lines. "Hello from the training lab" is invented readable text, and config.txt '
             'is a filename-shaped clue, not proof that a program opened that file. The tool was not run.',
             'The SIMULATED output has two lines that look like ordinary text, and nothing here proves anything at all.',
             'output_not_read'),
            ('Treating a readable string as proof of what a program did, for example assuming config.txt was used.',
             'Be careful when you read the results of any tool, because any tool can be misunderstood by a learner.',
             'mistake_not_from_lesson'),
            ('Treating a readable string as proof of what a program did, for example assuming config.txt was used.', 'Too short.', 'empty_section'),
        )
        for old, new, expected in cases:
            self.assertEqual(reason('intermediate', swap(GOOD_INTERMEDIATE, old, new)), expected, expected)
        self.assertEqual(reason('intermediate', swap(GOOD_INTERMEDIATE, 'Common mistake:', 'Mistake to avoid:')), 'missing_section')

    def test_each_requirement_of_the_advanced_level_is_enforced(self):
        cases = (
            ('-n changes the minimum length, -e selects an encoding such as 16-bit little-endian so UTF-16 text can '
             'appear, and -t prints each string\'s offset in the file. -a scans the whole file rather than only some sections.',
             'Other options exist that change what is shown, and a learner can read the manual page to find them all.',
             'options_missing'),
            ('Text that is encoded, compressed or split into pieces is missed, and a string says nothing about which '
             'instruction used it. A leftover or a decoy looks the same as a real message, so one familiar sentence is '
             'a weak clue.',
             'Any method has limits and a careful person keeps those limits in mind whenever the method is used again.',
             'limits_not_from_lesson'),
            ('Investigators treat readable text as a static first look at an unknown file that is not run. A filename or '
             'a greeting is a question for the next review step, and nobody closes a case on one readable string.',
             'Somebody could think about how this result might matter to the people who rely on the information.',
             'defender_view_missing'),
        )
        for old, new, expected in cases:
            self.assertEqual(reason('advanced', swap(GOOD_ADVANCED, old, new)), expected, expected)
        self.assertEqual(reason('advanced', swap(GOOD_ADVANCED, 'Internals:', 'How it works:')), 'missing_section')

    def test_option_words_come_from_the_tools_own_list_for_every_tool(self):
        for tool_id, lesson in LESSONS.items():
            full = compliant_answer('advanced', lesson['card'], lesson['teaching'])
            hint, words = ADVANCED_OPTIONS[tool_id]
            stripped = swap(full, hint, 'options that change what the tool finds and shows to the reader of its report')
            self.assertEqual(reason('advanced', stripped, tool_id), 'options_missing', tool_id)

    def test_flags_and_parts_of_every_tool_are_required_in_the_intermediate_answer(self):
        checked = 0
        for tool_id, lesson in LESSONS.items():
            full = compliant_answer('intermediate', lesson['card'], lesson['teaching'])
            tokens = [item['token'] for item in lesson['card']['command_preview']['tokens']]
            flags = [token for token in tokens[1:] if token.startswith('-')]
            for flag in flags:
                head, _sep, tail = full.partition('Reading the output:')
                broken = re.sub(r'(?<![\w-])' + re.escape(flag) + r'(?![\w-])', 'OPTION', head) + _sep + tail
                self.assertEqual(reason('intermediate', broken, tool_id), 'example_flag_missing', (tool_id, flag))
                checked += 1
        self.assertGreaterEqual(checked, 5)

    def test_the_simulated_output_must_be_read_for_every_tool(self):
        for tool_id, lesson in LESSONS.items():
            full = compliant_answer('intermediate', lesson['card'], lesson['teaching'])
            head, sep, tail = full.partition('Reading the output:')
            body, sep2, mistake = tail.partition('Common mistake:')
            generic = '\nThe output has some lines and a careful reader keeps in mind that the tool was not run here.\n'
            self.assertEqual(reason('intermediate', head + sep + generic + sep2 + mistake, tool_id), 'output_not_read', tool_id)

    def test_label_formats_and_order_are_tolerated(self):
        bold = GOOD_ADVANCED.replace('Limits:', '**Limits:**').replace('Internals:', '## Internals:')
        self.assertIsNone(reason('advanced', bold))
        self.assertIsNone(reason('advanced', 'Here is the explanation.\n' + GOOD_ADVANCED.upper().replace('-N', '-n')
                                 .replace('-E', '-e').replace('-T', '-t').replace('-A', '-a')))
        parts = split_sections(GOOD_ADVANCED, LEVEL_SECTIONS['advanced'])
        self.assertEqual(list(parts), ['Internals', 'Options beyond the example', 'Limits', 'Defender view'])
        self.assertIsNone(split_sections('Limits: only this', LEVEL_SECTIONS['advanced']))
        # a label that is only mentioned in running text is not a label
        self.assertEqual(reason('advanced', swap(GOOD_ADVANCED, '\nLimits:\n', ' and the Limits are below\n')), 'missing_section')


class MissingMarkerTests(unittest.TestCase):
    """missing_markers lists every failed requirement; shallow_reason reports only the first."""

    def markers(self, level, text, tool='strings'):
        lesson = LESSONS[tool]
        return missing_markers(level, text, lesson['card'], lesson['teaching'])

    def test_a_good_answer_and_beginner_have_no_missing_marker(self):
        self.assertEqual(self.markers('intermediate', GOOD_INTERMEDIATE), [])
        self.assertEqual(self.markers('advanced', GOOD_ADVANCED), [])
        self.assertEqual(self.markers('beginner', 'anything'), [])

    def test_first_marker_always_agrees_with_shallow_reason(self):
        corpus = [
            ('intermediate', WEAK_INTERMEDIATE), ('advanced', WEAK_ADVANCED), ('intermediate', ''), ('advanced', ''),
            ('intermediate', GOOD_INTERMEDIATE), ('advanced', GOOD_ADVANCED),
            ('intermediate', swap(GOOD_INTERMEDIATE, 'Reading the output:', 'Output:')),
            ('intermediate', swap(GOOD_INTERMEDIATE, '-a asks it', 'the flag asks it')),
            ('advanced', swap(GOOD_ADVANCED, 'Limits:\n', 'Limits:\nShort.\nX ')),
            ('advanced', swap(GOOD_ADVANCED, '-n changes the minimum length, -e selects an encoding such as 16-bit '
                              'little-endian so UTF-16 text can appear, and -t prints each string\'s offset in the file',
                              'there are several')),
        ]
        for tool in LESSONS:
            for level in ('intermediate', 'advanced'):
                corpus.append((level, compliant_answer(level, LESSONS[tool]['card'], LESSONS[tool]['teaching'])))
        for level, text in corpus:
            found = self.markers(level, text)
            first = None if not found else found[0].split(':')[0]
            self.assertEqual(first, reason(level, text), (level, text[:60]))

    def test_every_missing_part_is_listed_not_only_the_first(self):
        found = self.markers('intermediate', WEAK_INTERMEDIATE)
        codes = [item.split(':')[0] for item in found]
        self.assertEqual(codes[0], 'missing_section')
        self.assertIn('"Parts of the example", "Reading the output", "Common mistake"', found[0])
        # The content checks still run on the whole text, and say so, so a layout problem can be told apart.
        for code in ('example_flag_missing', 'output_not_read'):
            self.assertIn(code, codes)
        self.assertTrue(all('(whole text)' in item for item in found[1:]), found)
        advanced = [item.split(':')[0] for item in self.markers('advanced', WEAK_ADVANCED)]
        for code in ('missing_section', 'options_missing', 'defender_view_missing'):
            self.assertIn(code, advanced)

    def test_labeled_but_thin_or_off_lesson_parts_name_the_part_and_the_numbers(self):
        text = GOOD_INTERMEDIATE.replace('Common mistake:\n', 'Common mistake:\nIt is bad.')
        text = text.split('Common mistake:')[0] + 'Common mistake:\nIt is bad.'
        found = self.markers('intermediate', text)
        self.assertEqual([item.split(':')[0] for item in found][:2], ['empty_section', 'mistake_not_from_lesson'])
        self.assertIn('"Common mistake" (', found[0])
        self.assertIn('of %d characters)' % 40, found[0])
        self.assertIn('lesson words, needs 2', found[1])
        self.assertNotIn('(whole text)', ' '.join(found))
        no_flag = self.markers('intermediate', swap(GOOD_INTERMEDIATE, '-a asks it', 'the flag asks it'))
        self.assertEqual(no_flag, ['example_flag_missing: -a'])

    def test_markers_never_copy_the_answer_text(self):
        secret = 'zq-unique-answer-token-5521'
        for level in ('intermediate', 'advanced'):
            for item in self.markers(level, secret + ' ' + WEAK_ADVANCED):
                self.assertNotIn(secret, item)


class OverclaimScreenTests(unittest.TestCase):
    def test_claims_that_the_tool_finds_vulnerabilities_or_entry_points_are_refused(self):
        for text in ('It is used for identifying potential entry points in a binary.',
                     'strings can find vulnerabilities quickly.',
                     'Nmap discovers hidden attack surfaces.',
                     'This helps detect exploitable weaknesses.'):
            self.assertTrue(overclaims_capability(text), text)
            self.assertFalse(valid_teacher_response({'text': text}), text)

    def test_denials_and_plain_mentions_are_allowed(self):
        for text in ('It does not identify vulnerabilities.',
                     "strings can't find entry points; it only shows readable text.",
                     'An open port is a clue, not a vulnerability.',
                     'The lesson never claims the tool finds weaknesses.',
                     'Finding the readable text is the whole job.'):
            self.assertFalse(overclaims_capability(text), text)

    def test_educational_context_and_human_actors_are_allowed(self):
        for text in (
            'Security analysts identify potential entry points through manual code audit.',
            'Researchers discover vulnerabilities in embedded firmware by inspecting memory layouts.',
            'Students learn how attackers identify potential entry points in network services.',
            'Developers find weaknesses during peer code reviews.',
            'In this lesson we will learn how to identify potential entry points in toy C programs.',
            'Auditors uncover weaknesses in smart contracts during formal verification.',
        ):
            self.assertFalse(overclaims_capability(text), text)

    def test_direct_application_and_tool_overclaims_remain_refused(self):
        for text in (
            'MyCyberAI finds vulnerabilities in your binary.',
            'This application discovers hidden vulnerabilities in your binary.',
            'I will find vulnerabilities for you.',
            'We can identify potential entry points on your network.',
            'Security analysts use strings to find vulnerabilities.',
            'The tool discovers weaknesses in your software.',
        ):
            self.assertTrue(overclaims_capability(text), text)


class OverclaimQuoteTests(unittest.TestCase):
    def test_a_closing_quote_does_not_let_an_earlier_denial_excuse_a_later_claim(self):
        denial = 'Investigators do not run a sample to "see if the text was real."'
        claim = 'This lets you identify potential entry points and find vulnerabilities.'
        for closer in ('"', "'", ')', '\u201d', ''):
            text = denial.replace('."', '.' + closer) + ' ' + claim
            self.assertTrue(overclaims_capability(text), repr(closer))
        self.assertFalse(overclaims_capability(denial))
        self.assertFalse(overclaims_capability(denial + ' It does not identify vulnerabilities.'))


class WorkflowIntegrationTests(unittest.TestCase):
    def setUp(self):
        for target in ('socket.create_connection', 'socket.getaddrinfo'):
            guard = patch(target, side_effect=OSError('network blocked in offline test'))
            guard.start()
            self.addCleanup(guard.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        settings = Settings(
            database=str(Path(self.temp.name) / 'w.sqlite3'), research_online=False, research_scheduler_enabled=False,
            kali_ssh_enabled=False, lab_enabled=False, live_teacher_enabled=False)

        class FakeModel:
            async def status(self):
                return True

            async def stream(self, messages):
                yield 'unused'

        class Teacher:
            texts = {}

            def answer(self, *, message, level, card, teaching):
                return {'text': self.texts[level]}

        self.teacher = Teacher()
        self.client = TestClient(create_app(settings, FakeModel(), workflow_teacher=self.teacher))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.session = self.client.post('/api/learning/workflow/sessions', json={'tool_id': 'strings'}).json()['id']

    def ask(self, level, message='Explain what this tool is for'):
        response = self.client.post('/api/learning/workflow/sessions/%s/teacher' % self.session,
                                    json={'message': message, 'level': level})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_good_answers_for_all_three_levels_are_accepted(self):
        self.teacher.texts = {'beginner': GOOD_BEGINNER, 'intermediate': GOOD_INTERMEDIATE, 'advanced': GOOD_ADVANCED}
        for level in LEVELS:
            body = self.ask(level)
            self.assertEqual(body['teacher_status'], 'answered', level)
            self.assertEqual(body['text'], self.teacher.texts[level])

    def test_weak_answers_fall_back_to_the_levels_own_built_in_text_with_their_own_status(self):
        self.teacher.texts = {'beginner': GOOD_BEGINNER, 'intermediate': WEAK_ADVANCED, 'advanced': WEAK_ADVANCED}
        self.assertEqual(self.ask('beginner')['teacher_status'], 'answered')
        for level in ('intermediate', 'advanced'):
            body = self.ask(level)
            self.assertEqual(body['teacher_status'], 'fallback_shallow', level)
            self.assertEqual(body['teacher'], 'stub')
            self.assertEqual(body['attempted_teacher'], 'injected')
            expected = stub_answer('Explain what this tool is for', level, STRINGS['card'], STRINGS['teaching'])
            self.assertEqual(body['text'], expected['text'])
            self.assertEqual((body['label'], body['ran'], body['execution_enabled'], body['q1']),
                             ('SIMULATED', False, False, 'BLOCKED'))
            self.assertNotIn('fallback_reason', body)

    def test_the_entry_point_claim_is_stopped_as_invalid_not_shallow(self):
        self.teacher.texts = {'beginner': GOOD_BEGINNER, 'intermediate': WEAK_INTERMEDIATE, 'advanced': GOOD_ADVANCED}
        self.assertEqual(self.ask('intermediate')['teacher_status'], 'fallback_invalid')

    def test_a_shallow_answer_is_not_kept_as_a_model_answer_for_later_comparison(self):
        self.teacher.texts = {'beginner': GOOD_BEGINNER, 'intermediate': WEAK_ADVANCED, 'advanced': GOOD_ADVANCED}
        self.ask('intermediate')
        self.assertEqual(self.ask('advanced')['teacher_status'], 'answered')

    def test_beginner_is_not_held_to_the_labeled_parts(self):
        self.teacher.texts = {'beginner': 'Short plain answer with an analogy about a toy box. Nothing ran.',
                              'intermediate': GOOD_INTERMEDIATE, 'advanced': GOOD_ADVANCED}
        self.assertEqual(self.ask('beginner')['teacher_status'], 'answered')

    def test_restart_aliases_skip_the_check(self):
        self.teacher.texts = {'beginner': WEAK_ADVANCED, 'intermediate': WEAK_ADVANCED, 'advanced': WEAK_ADVANCED}
        body = self.ask('advanced', 'x.x')
        self.assertTrue(body['restart'])
        self.assertNotIn('teacher_status', body)


class SourceTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[1] / 'mycyberai'

    def test_the_answer_builder_is_not_used_by_the_live_path(self):
        for name in ('learning_workflow.py', 'local_qwen_workflow_teacher.py', 'workflow_teacher_response.py', 'api.py'):
            tree = ast.parse((self.ROOT / name).read_text(encoding='utf-8-sig'))
            used = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)} | {
                alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) for alias in node.names}
            self.assertNotIn('compliant_answer', used, name)

    def test_the_structure_module_imports_only_re_and_does_no_io(self):
        tree = ast.parse((self.ROOT / 'level_structure.py').read_text(encoding='utf-8'))
        imported = [alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names]
        imported += [node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        self.assertEqual(imported, ['re'])
        calls = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(calls & {'open', 'eval', 'exec', 'compile', '__import__', 'print'})


if __name__ == '__main__':
    unittest.main()
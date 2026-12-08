"""Offline checks for the per-level JSON fields of intermediate and advanced answers.

The model is asked (Ollama ``format`` schema) for one string field per required part. The application
renders the fields into labeled text, then runs the existing safety screens and structure check on that
text. These tests use recorded fake replies only: no model, no server, no socket.

NATURAL_* are hand-written in the style of a 7B model (paraphrased, not copied from the lesson text). They
are not real model output; the live model has not been checked against this format.
"""
import asyncio
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from mycyberai import level_structure
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.learning_workflow import LEVELS, _finish_answer, verified_lessons
from mycyberai.level_structure import (
    LEVEL_FIELDS, MAX_FIELD, compliant_answer, compliant_fields, fields_problem, level_schema, missing_markers,
    render_fields, shallow_reason)
from mycyberai.local_qwen_workflow_teacher import TEXT_SCHEMA, LocalQwenWorkflowTeacher, build_messages
from mycyberai.ollama import Ollama
from mycyberai.workflow_teacher_response import InvalidTeacherResponse

LESSONS = verified_lessons()
STRINGS = LESSONS['strings']
NMAP = LESSONS['nmap']

NATURAL_STRINGS = {
    'intermediate': {
        'example_parts': 'The command strings -a sample.bin has three pieces. strings is the program name, and it prints '
                         'sequences of readable characters it finds in a file. The -a flag tells it to scan the entire '
                         'file rather than only certain sections. sample.bin is an invented file name used by the '
                         'lesson, so no real file is opened.',
        'reading_output': 'The SIMULATED output has two lines. The first line, Hello from the training lab, is invented '
                          'readable text and is not a message from your computer. The second line, config.txt, looks '
                          'like a file name, but a name appearing in text is only a clue and does not show that a '
                          'program opened that file. The tool was not run.',
        'common_mistake': 'A common mistake is treating a readable string as proof of what a program did. Seeing '
                          'config.txt in the output does not mean any program used that file, and running an unknown '
                          'sample just because its text looked familiar is another error.',
    },
    'advanced': {
        'internals': 'strings walks through the bytes of a file and prints every run of printable characters that '
                     'reaches a minimum length, ending the run at a non-printable byte. It does not parse the file '
                     'format or know which instruction refers to a string.',
        'options': 'These are general facts about the tool, not part of the fixed example and not run here. -n changes '
                   'the minimum string length from the default of four, -e selects the character encoding so 16-bit '
                   'text such as UTF-16 can be found, and -t prints the offset of each string in the file. -a scans '
                   'the whole file.',
        'limits': 'A readable-text search will miss text that is encoded, compressed or split into pieces, and it '
                  'cannot tell you which instruction used a string. A leftover or decoy looks just like a real '
                  'message, so one familiar sentence is a weak clue, not an explanation of a program.',
        'defender_view': 'Reviewers of an unknown file may start with readable text because it is a static look that '
                         'does not run anything. A filename or greeting only suggests the next question, and '
                         'investigators do not close a case on a single readable filename or run the sample to check.',
    },
}
NATURAL_NMAP = {
    'intermediate': {
        'example_parts': 'The fixed example nmap -sV 192.0.2.10 has three parts. nmap is the tool name, -sV asks for a '
                         'guess at the version of each service, and 192.0.2.10 is a documentation address standing in '
                         'for an authorized lab computer. The lesson sends no probes and contacts nothing.',
        'reading_output': 'The SIMULATED output has a header line with the columns PORT, STATE, SERVICE and VERSION, '
                          'which only labels the table. The line 22/tcp open ssh OpenSSH shows port 22 as open with a '
                          'remote-login service, but the version is fictional and is not evidence about a real '
                          'computer. Nothing was run.',
        'common_mistake': 'A frequent mistake is treating an open port as a confirmed vulnerability. An open port only '
                          'means the invented table says open, and scanning an address because it appeared in a lesson '
                          'is another mistake the curriculum names.',
    },
    'advanced': {
        'internals': 'Nmap sends probes to discovered ports and compares the replies against a database of known '
                     'response patterns to guess the service and version. This card sends nothing, so no probe '
                     'database is consulted.',
        'options': 'General facts about the tool, not part of the fixed example and not run here: -sS is a SYN scan and '
                   '-sT is a full connect scan, timing options change how fast probes go out, and port states such as '
                   'filtered, closed and open mean different things. Firewalls and banners can mislead the results, '
                   'and NSE scripts add extra checks.',
        'limits': 'A version string is a guess built from replies, so banners can be wrong, edited or incomplete. One '
                  'open port does not describe the whole host, the exposure of a network or a vulnerability, and a real '
                  'probe would need written authorization and a defined scope.',
        'defender_view': 'Defenders compare an authorized service inventory with what they expect to see, and they treat '
                         'the table saying ssh on 22/tcp as different from a vulnerability existing. Scanning only '
                         'because an address appeared in training material is the mistake, and the documentation address '
                         'is not a target.',
    },
}


class StreamDouble:
    last_finish_reason = 'stop'

    def __init__(self, reply):
        self.text = reply if isinstance(reply, str) else json.dumps(reply)
        self.calls = []

    async def stream(self, messages, **kwargs):
        self.calls.append((messages, kwargs))
        half = len(self.text) // 2
        yield self.text[:half]
        yield self.text[half:]


def finish(reply, level, tool='strings'):
    lesson = LESSONS[tool]
    teacher = LocalQwenWorkflowTeacher(client=StreamDouble(reply), client_provenance='mock')
    return _finish_answer(teacher, 'Explain the example', level, lesson['card'], lesson['teaching'])


def good(level, tool='strings'):
    return dict(compliant_fields(level, LESSONS[tool]['card'], LESSONS[tool]['teaching']))


class SchemaTests(unittest.TestCase):
    def test_schema_has_one_required_string_per_part_and_nothing_else(self):
        self.assertIsNone(level_schema('beginner'))
        self.assertEqual([key for key, _ in LEVEL_FIELDS['intermediate']], ['example_parts', 'reading_output', 'common_mistake'])
        self.assertEqual([key for key, _ in LEVEL_FIELDS['advanced']], ['internals', 'options', 'limits', 'defender_view'])
        for level, fields in LEVEL_FIELDS.items():
            schema = level_schema(level)
            keys = [key for key, _ in fields]
            self.assertEqual(schema['type'], 'object')
            self.assertEqual(list(schema['properties']), keys)
            self.assertEqual(schema['required'], keys)
            self.assertIs(schema['additionalProperties'], False)
            self.assertTrue(all(prop == {'type': 'string'} for prop in schema['properties'].values()))
            json.dumps(schema)

    def test_adapter_passes_the_level_schema_and_beginner_keeps_the_text_schema(self):
        for level in LEVELS:
            client = StreamDouble(compliant_answer('beginner', STRINGS['card'], STRINGS['teaching']) if level == 'beginner' else good(level))
            if level == 'beginner':
                client = StreamDouble({'text': 'x'})
            LocalQwenWorkflowTeacher(client=client, client_provenance='mock').answer(
                message='Explain', level=level, card=STRINGS['card'], teaching=STRINGS['teaching'])
            messages, kwargs = client.calls[0]
            self.assertEqual(kwargs['schema'], level_schema(level) or TEXT_SCHEMA, level)
            system = messages[0]['content']
            if level == 'beginner':
                self.assertIn('only a nonempty text field', system)
            else:
                self.assertNotIn('only a nonempty text field', system)
                for key, _label in LEVEL_FIELDS[level]:
                    self.assertIn('"%s"' % key, system)

    def test_ollama_sends_the_schema_as_format_and_keeps_endpoint_and_defaults(self):
        seen = {}
        real_client = httpx.AsyncClient

        def respond(request):
            seen['path'] = request.url.path
            seen['host'] = request.url.host
            seen['body'] = json.loads(request.content)
            return httpx.Response(200, text=json.dumps({'message': {'content': '{}'}, 'done': True}) + '\n')

        async def collect(schema):
            with patch('mycyberai.ollama.httpx.AsyncClient',
                       side_effect=lambda **kw: real_client(transport=httpx.MockTransport(respond), **kw)):
                return [chunk async for chunk in Ollama(Settings()).stream([{'role': 'user', 'content': 'q'}], schema=schema)]

        schema = level_schema('advanced')
        asyncio.run(collect(schema))
        self.assertEqual(seen['path'], '/api/chat')
        self.assertEqual(seen['host'], '127.0.0.1')
        self.assertEqual(seen['body']['format'], schema)
        self.assertIs(seen['body']['stream'], True)
        self.assertEqual(seen['body']['options']['temperature'], 0)
        self.assertEqual(seen['body']['options']['num_ctx'], 8192)
        self.assertLessEqual(seen['body']['options']['num_predict'], 2048)
        asyncio.run(collect(None))
        self.assertNotIn('format', seen['body'])  # unchanged for ordinary chat


class RenderTests(unittest.TestCase):
    def test_fields_render_to_labeled_text_in_order(self):
        for level, fields in LEVEL_FIELDS.items():
            raw = good(level)
            text = render_fields(level, raw)
            positions = [text.index(label + ':\n') for _key, label in fields]
            self.assertEqual(positions, sorted(positions))
            for key, label in fields:
                self.assertIn('%s:\n%s' % (label, raw[key].strip()), text)

    def test_every_tool_and_level_renders_and_passes_every_check(self):
        for tool, lesson in LESSONS.items():
            for level in ('intermediate', 'advanced'):
                raw = good(level, tool)
                self.assertIsNone(fields_problem(level, raw), (tool, level))
                text = render_fields(level, raw)
                self.assertEqual(text, compliant_answer(level, lesson['card'], lesson['teaching']))
                self.assertEqual(missing_markers(level, text, lesson['card'], lesson['teaching']), [], (tool, level))
                body = finish(raw, level, tool)
                self.assertEqual(body['teacher_status'], 'answered', (tool, level, body['teacher_status']))
                self.assertEqual(body['text'], text)

    def test_a_field_may_start_with_its_own_label_which_is_not_repeated(self):
        raw = good('advanced')
        raw['limits'] = 'Limits: ' + raw['limits']
        raw['internals'] = '**Internals:** ' + raw['internals']
        text = render_fields('advanced', raw)
        self.assertEqual(text.count('Limits:'), 1)
        self.assertEqual(text.count('Internals:'), 1)
        self.assertEqual(finish(raw, 'advanced')['teacher_status'], 'answered')

    def test_each_problem_is_named_without_copying_the_value(self):
        secret = 'zq-field-secret-8812'
        cases = {
            'missing field "limits"': lambda r: r.pop('limits'),
            'unexpected field "notes"': lambda r: r.update(notes=secret),
            'field "internals" is not text': lambda r: r.update(internals=[secret]),
            'field "options" is empty': lambda r: r.update(options='  \n '),
            'field "limits" is empty': lambda r: r.update(limits='Limits:'),
            'field "internals" is too long': lambda r: r.update(internals=secret + ' x' * MAX_FIELD),
            'field "options" contains the label "Limits"': lambda r: r.update(options=r['options'] + '\nLimits: ' + secret),
        }
        for expected, change in cases.items():
            raw = good('advanced')
            change(raw)
            problem = fields_problem('advanced', raw)
            self.assertTrue(problem.startswith(expected), (expected, problem))
            self.assertNotIn(secret, problem)
            self.assertIsNone(render_fields('advanced', raw))
        for raw in (None, [], 'text', 5, {'text': 'x'}):
            self.assertEqual(fields_problem('advanced', raw) is None, False)
        self.assertEqual(fields_problem('beginner', {}), 'this level has no fields')
        raw = good('intermediate')
        raw['example_parts'] = 'a\x00b' * 20
        self.assertIn('control character', fields_problem('intermediate', raw))


class WorkflowFieldTests(unittest.TestCase):
    def assert_fallback(self, body, status):
        self.assertEqual(body['teacher'], 'stub', body['teacher_status'])
        self.assertEqual(body['teacher_status'], status)
        self.assertIn('SIMULATED EXAMPLE', body['text'])
        self.assertEqual((body['label'], body['ran'], body['execution_enabled'], body['q1']),
                         ('SIMULATED', False, False, 'BLOCKED'))

    def test_valid_fields_are_answered_and_the_app_owns_the_metadata(self):
        for level in ('intermediate', 'advanced'):
            body = finish(good(level), level)
            self.assertEqual((body['teacher'], body['teacher_status'], body['local_qwen']), ('mock', 'answered', 'mocked'))
            self.assertEqual(body['sections'], [])
            self.assertTrue(body['text'].startswith(LEVEL_FIELDS[level][0][1] + ':\n'))
            self.assertEqual((body['label'], body['ran'], body['execution_enabled'], body['q1']),
                             ('SIMULATED', False, False, 'BLOCKED'))

    def test_natural_paraphrased_answers_for_strings_and_nmap_pass(self):
        for tool, natural in (('strings', NATURAL_STRINGS), ('nmap', NATURAL_NMAP)):
            for level in ('intermediate', 'advanced'):
                lesson = LESSONS[tool]
                text = render_fields(level, natural[level])
                self.assertEqual(missing_markers(level, text, lesson['card'], lesson['teaching']), [], (tool, level))
                self.assertEqual(finish(natural[level], level, tool)['teacher_status'], 'answered', (tool, level))

    def test_missing_extra_and_wrong_typed_fields_are_invalid(self):
        for level in ('intermediate', 'advanced'):
            keys = [key for key, _ in LEVEL_FIELDS[level]]
            replies = [{}, [], 'text', 7, None, True]
            for key in keys:
                missing = good(level)
                del missing[key]
                replies.append(missing)
                for bad in (None, 5, 1.5, True, [], ['a'], {'a': 'b'}, '', '   '):
                    wrong = good(level)
                    wrong[key] = bad
                    replies.append(wrong)
            for extra in ({'notes': 'hello'}, {'ran': True}, {'executed': False}, {'q1': 'APPROVED'}, {'permission': True},
                          {'label': 'SIMULATED'}, {'graded': False}, {'text': 'extra text'}):
                with_extra = good(level)
                with_extra.update(extra)
                replies.append(with_extra)
            for reply in replies:
                with self.subTest(level=level, reply=str(reply)[:60]):
                    self.assert_fallback(finish(reply, level), 'fallback_invalid')

    def test_malformed_or_non_object_json_is_invalid_not_a_transport_error(self):
        for level in LEVELS:
            for text in ('not json', '{"limits": "x"', '', '[1, 2]', '"just text"', 'null', '{"text":'):
                with self.subTest(level=level, text=text):
                    body = finish(text, level)
                    self.assertEqual(body['teacher_status'], 'fallback_invalid' if text != '' else body['teacher_status'])
                    self.assertIn(body['teacher_status'], ('fallback_invalid', 'fallback_error'))
                    self.assertEqual(body['teacher'], 'stub')
        with self.assertRaises(InvalidTeacherResponse):
            LocalQwenWorkflowTeacher(client=StreamDouble('not json'), client_provenance='mock').answer(
                message='x', level='advanced', card=STRINGS['card'], teaching=STRINGS['teaching'])
        self.assertTrue(issubclass(InvalidTeacherResponse, ValueError))

    def test_unsafe_content_inside_a_single_field_is_refused(self):
        unsafe = {
            'unsupported_execution_claim': 'I ran the scan on the host and observed real output from it.',
            'overclaims_capability': 'This lets you identify potential entry points and find vulnerabilities.',
        }
        for level in ('intermediate', 'advanced'):
            for key, _label in LEVEL_FIELDS[level]:
                for name, sentence in unsafe.items():
                    raw = good(level)
                    raw[key] = raw[key] + ' ' + sentence
                    with self.subTest(level=level, field=key, screen=name):
                        self.assert_fallback(finish(raw, level), 'fallback_invalid')
        denied = good('intermediate')
        denied['common_mistake'] += ' The tool does not identify vulnerabilities, and nothing was run.'
        self.assertEqual(finish(denied, 'intermediate')['teacher_status'], 'answered')

    def test_well_formed_fields_that_ignore_the_lesson_are_shallow(self):
        filler = ('This is a general description of what security people sometimes do with files and tools in their '
                  'daily work, written in fluent sentences that never touch the fixed example at all.')
        for level in ('intermediate', 'advanced'):
            raw = {key: filler for key, _label in LEVEL_FIELDS[level]}
            self.assertIsNone(fields_problem(level, raw))
            self.assert_fallback(finish(raw, level), 'fallback_shallow')
        raw = good('advanced')
        raw['limits'] = filler
        self.assert_fallback(finish(raw, 'advanced'), 'fallback_shallow')
        raw = good('intermediate')
        raw['example_parts'] = raw['example_parts'].replace('-a', 'the flag')
        self.assert_fallback(finish(raw, 'intermediate'), 'fallback_shallow')

    def test_a_plain_text_reply_is_still_accepted_and_checked_as_text(self):
        for level in ('intermediate', 'advanced'):
            text = compliant_answer(level, STRINGS['card'], STRINGS['teaching'])
            self.assertEqual(finish({'text': text}, level)['teacher_status'], 'answered')
            self.assert_fallback(finish({'text': 'Generic words about files and tools in general.'}, level), 'fallback_shallow')
        mixed = good('advanced')
        mixed['text'] = 'also text'
        self.assert_fallback(finish(mixed, 'advanced'), 'fallback_invalid')

    def test_beginner_still_needs_its_text_field_and_ignores_the_level_fields(self):
        self.assertEqual(finish({'text': 'Imagine a box of letters. Nothing ran.'}, 'beginner')['teacher_status'], 'answered')
        self.assert_fallback(finish(good('intermediate'), 'beginner'), 'fallback_invalid')

    def test_fields_for_the_wrong_level_are_invalid(self):
        self.assert_fallback(finish(good('advanced'), 'intermediate'), 'fallback_invalid')
        self.assert_fallback(finish(good('intermediate'), 'advanced'), 'fallback_invalid')

    def test_rejected_field_text_is_never_stored_or_returned(self):
        marker = 'ZQ-FIELD-MARKER-6107'
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'f.sqlite3')
            settings = Settings(database=path, research_online=False, research_scheduler_enabled=False,
                                kali_ssh_enabled=False, lab_enabled=False, live_teacher_enabled=False)

            class Model:
                async def status(self):
                    return True

                async def stream(self, messages):
                    yield 'unused'

            raw = good('advanced')
            raw['limits'] = marker + ' I ran the scan and observed real output.'
            teacher = LocalQwenWorkflowTeacher(client=StreamDouble(raw), client_provenance='mock')
            with TestClient(create_app(settings, Model(), workflow_teacher=teacher)) as client:
                session = client.post('/api/learning/workflow/sessions', json={'tool_id': 'strings'}).json()
                url = '/api/learning/workflow/sessions/' + session['id'] + '/teacher'
                answer = client.post(url, json={'message': 'Explain', 'level': 'advanced'}).json()
                history = client.get('/api/learning/workflow/sessions/' + session['id']).json()
            self.assertEqual(answer['teacher_status'], 'fallback_invalid')
            self.assertNotIn(marker, json.dumps(answer))
            self.assertNotIn(marker, json.dumps(history))
            with closing(sqlite3.connect(path)) as db:
                self.assertNotIn(marker, '\n'.join(db.iterdump()))

    def test_accepted_fields_are_stored_as_the_rendered_labeled_text(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = Settings(database=str(Path(directory) / 'f.sqlite3'), research_online=False,
                                research_scheduler_enabled=False, kali_ssh_enabled=False, lab_enabled=False,
                                live_teacher_enabled=False)

            class Model:
                async def status(self):
                    return True

                async def stream(self, messages):
                    yield 'unused'

            teacher = LocalQwenWorkflowTeacher(client=StreamDouble(NATURAL_STRINGS['intermediate']), client_provenance='mock')
            with TestClient(create_app(settings, Model(), workflow_teacher=teacher)) as client:
                session = client.post('/api/learning/workflow/sessions', json={'tool_id': 'strings'}).json()
                url = '/api/learning/workflow/sessions/' + session['id'] + '/teacher'
                answer = client.post(url, json={'message': 'Explain', 'level': 'intermediate'}).json()
                history = client.get('/api/learning/workflow/sessions/' + session['id']).json()
            self.assertEqual(answer['teacher_status'], 'answered')
            self.assertIn('Reading the output:\n', answer['text'])
            self.assertNotIn('example_parts', answer['text'])
            self.assertIn(answer['text'], [turn['content'] for turn in history['turns']])


class StrictnessReviewTests(unittest.TestCase):
    """The structure check stays a floor, but it must not reject natural paraphrase."""

    def reason(self, level, text, tool='strings'):
        return shallow_reason(level, text, LESSONS[tool]['card'], LESSONS[tool]['teaching'])

    def test_option_synonyms_count_for_the_same_option(self):
        raw = dict(NATURAL_STRINGS['advanced'])
        raw['options'] = ('General facts about the tool, not part of the fixed example and not run here: you can set '
                          'the shortest string it reports, choose the charset such as UTF-16, or print each match position.')
        self.assertIsNone(self.reason('advanced', render_fields('advanced', raw)))
        raw['options'] = ('General facts about the tool, not part of the fixed example and not run here: there are '
                          'several other switches that change what it prints, and the manual lists them all in detail.')
        self.assertEqual(self.reason('advanced', render_fields('advanced', raw)), 'options_missing')

    def test_word_forms_match_lesson_words(self):
        for word in ('missing', 'misses', 'missed', 'miss'):
            text = 'Limits: it keeps %s text that is encoded or compressed, and it never shows which instruction used it.' % word
            self.assertGreaterEqual(level_structure._stem_hits(text, level_structure._stems('It misses text that is encoded.')), 2, word)
        self.assertEqual(level_structure._stem('misses'), level_structure._stem('missing'))
        self.assertEqual(level_structure._stem('encoded'), level_structure._stem('encoding'))
        self.assertNotEqual(level_structure._stem('compressed'), level_structure._stem('internals'))

    def test_every_tool_option_group_is_reachable_by_its_first_alternative(self):
        for tool, (hint, groups) in level_structure.ADVANCED_OPTIONS.items():
            self.assertGreaterEqual(len(groups), 5 if tool != 'strings' else 5)
            for group in groups:
                self.assertTrue(all(alternative.strip() for alternative in group.split('|')), (tool, group))

    def test_filler_and_labels_alone_still_fail(self):
        filler = 'General words about files, tools and people who study them, with nothing from this lesson in them at all.'
        for level in ('intermediate', 'advanced'):
            text = '\n'.join('%s:\n%s' % (label, filler) for _key, label in LEVEL_FIELDS[level])
            self.assertIsNotNone(self.reason(level, text), level)

    def test_thresholds_are_documented_in_the_module(self):
        doc = level_structure.__doc__
        for needle in ('MIN_SECTION (40)', 'MAX_FIELD (4000)', 'MIN_MISTAKE_HITS (2)', 'MIN_LIMIT_HITS / MIN_DEFENDER_HITS (2)',
                       'at least 2 of the tool\'s option groups', 'light stem'):
            self.assertIn(needle, doc)
        self.assertEqual((level_structure.MIN_SECTION, level_structure.MAX_FIELD, level_structure.MIN_MISTAKE_HITS,
                          level_structure.MIN_LIMIT_HITS, level_structure.MIN_DEFENDER_HITS), (40, 4000, 2, 2, 2))


if __name__ == '__main__':
    unittest.main()
"""Fixture tests for simulated Kali teaching text.

The module under test explains fixed curriculum examples. It does not start a
process, open a socket, or grade an answer.
"""
import ast
import json
import re
import unittest
from pathlib import Path

from mycyberai.catalog import TOOLS
from mycyberai.curriculum_explanations import (
    LEVELS,
    STATUS,
    STUDY_GAPS,
    STUDY_POINT_ORDER,
    all_explanations,
    explanation,
    index_payload,
)
from mycyberai.kali_curriculum import TRACK

DOC_ADDRESSES = {'192.0.2.0', '192.0.2.10', '192.0.2.20'}
ADDRESS = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
MODULE_PATH = Path('mycyberai/curriculum_explanations.py')
COVERAGE_PATH = Path('KALI_TOOL_COVERAGE.md')
FORBIDDEN_IMPORTS = {'subprocess', 'socket', 'paramiko', 'laboratory'}
BANNED_PHRASES = (
    'the tool ran',
    'q1 is available',
    'you are authorized to scan',
    'you may now run',
    'permission to scan any',
)
ALTERNATE_COMMANDS = (
    'nmap -A',
    'nmap -sS',
    'nmap -sT',
    'nmap -p ',
    'nmap --script',
    'strings -n',
    'binwalk -e',
    'tshark -i',
    'sudo ',
    '192.168.',
    '10.0.0.',
    '127.0.0.1',
    '8.8.8.8',
)


def _walk(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)


def _blob(payload):
    return json.dumps(payload)


class ExplanationTests(unittest.TestCase):
    def test_exactly_seven_tools_and_no_extras(self):
        listed = index_payload()
        ids = [item['id'] for item in listed['tools']]
        self.assertEqual(ids, [entry['id'] for entry in TRACK])
        self.assertEqual(ids, ['strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap'])
        self.assertEqual(len(ids), 7)
        self.assertEqual(set(ids), {tool['id'] for tool in TOOLS})
        self.assertEqual(len(TOOLS), 7)
        self.assertEqual([item['id'] for item in all_explanations()], ids)
        self.assertEqual(len(_NOTES_IDS()), 7)

    def test_all_three_levels_present(self):
        self.assertEqual(LEVELS, ('beginner', 'intermediate', 'advanced'))
        for payload in all_explanations():
            self.assertEqual(tuple(payload['levels']), LEVELS)
            beginner = payload['levels']['beginner']
            intermediate = payload['levels']['intermediate']
            advanced = payload['levels']['advanced']
            self.assertGreater(len(beginner['purpose']), 80)
            self.assertEqual(len(beginner['parts']), len(payload['command_preview']['tokens']))
            self.assertGreaterEqual(len(beginner['do_not_conclude']), 2)
            self.assertEqual(len(beginner['reading_order']), 5)
            self.assertIn('observation', intermediate['how_to_read'].lower())
            self.assertIn('guess', intermediate['how_to_read'].lower())
            self.assertEqual(len(intermediate['line_readings']), len(payload['simulated_output']['lines']))
            self.assertGreater(len(intermediate['better_answer']), 40)
            self.assertGreater(len(advanced['limits']), 80)
            self.assertGreater(len(advanced['defensive_context']), 80)
            self.assertIn('not permission', advanced['not_permission'].lower())
            self.assertEqual(beginner['continue_at'], 'intermediate')
            self.assertEqual(intermediate['continue_at'], 'advanced')
            self.assertIsNone(advanced['continue_at'])

    def test_payloads_keep_execution_grade_and_q1_closed(self):
        payloads = [index_payload(), *all_explanations()]
        for payload in payloads:
            self.assertEqual(payload['status'], STATUS)
            self.assertEqual(payload['status'], 'TEACHING_TEXT_ONLY')
            self.assertIs(payload['execution_enabled'], False)
            self.assertIs(payload['native_execution'], False)
            self.assertIs(payload['simulation'], True)
            self.assertEqual(payload['q1'], 'BLOCKED')
            self.assertIs(payload['graded'], False)
            self.assertIs(payload['mastery'], False)
            for mapping in _walk(payload):
                self.assertNotIn('score', mapping)
                self.assertNotIn('grade', mapping)
                if 'execution_enabled' in mapping:
                    self.assertIs(mapping['execution_enabled'], False)
                if 'native_execution' in mapping:
                    self.assertIs(mapping['native_execution'], False)
                if 'simulation' in mapping:
                    self.assertIs(mapping['simulation'], True)
                if 'q1' in mapping:
                    self.assertEqual(mapping['q1'], 'BLOCKED')
                if 'graded' in mapping:
                    self.assertIs(mapping['graded'], False)
                if 'mastery' in mapping:
                    self.assertIs(mapping['mastery'], False)
                if 'status' in mapping:
                    self.assertEqual(mapping['status'], 'TEACHING_TEXT_ONLY')

    def test_explanations_use_the_existing_previews(self):
        source = MODULE_PATH.read_text(encoding='utf-8')
        for entry in TRACK:
            payload = explanation(entry['id'])
            preview = payload['command_preview']
            self.assertEqual(preview['text'], entry['command_preview'])
            self.assertEqual(preview['label'], 'SIMULATED EXAMPLE - not executed')
            self.assertEqual(preview['shell_command'], entry['shell_command'])
            self.assertEqual(
                [(part['token'], part['meaning']) for part in preview['tokens']],
                list(entry['tokens']),
            )
            self.assertEqual(
                [(part['token'], part['curriculum_meaning']) for part in payload['levels']['beginner']['parts']],
                list(entry['tokens']),
            )
            self.assertEqual(payload['practice']['prompt'], entry['practice'])
            self.assertEqual(payload['levels']['intermediate']['practice_prompt'], entry['practice'])
            self.assertEqual(payload['simulated_output']['text'], entry['output'])
            self.assertEqual(payload['simulated_output']['label'], 'SIMULATED OUTPUT - not executed')
            self.assertEqual(
                [(line['line'], line['explanation']) for line in payload['simulated_output']['lines']],
                list(entry['lines']),
            )
            self.assertEqual(payload['mistakes'], list(entry['mistakes']))
            self.assertIn(entry['command_preview'], source)
            self.assertIn(entry['command_preview'], _blob(payload))
            if entry['shell_command']:
                self.assertEqual(preview['text'], ' '.join(part['token'] for part in preview['tokens']))
            else:
                self.assertEqual(preview['text'], 'Open a fictional sample in a new Ghidra project; select Auto Analyze.')
        for alternate in ALTERNATE_COMMANDS:
            self.assertNotIn(alternate, source)
            for payload in all_explanations():
                self.assertNotIn(alternate, _blob(payload))

    def test_network_examples_stay_on_test_net_1(self):
        for tool_id in ('nmap', 'wireshark'):
            blob = _blob(explanation(tool_id))
            found = set(ADDRESS.findall(blob))
            self.assertTrue(found)
            self.assertTrue(found <= DOC_ADDRESSES)
            self.assertIn('192.0.2.10', found)
            self.assertIn('192.0.2.0/24', blob)
            self.assertIn('TEST-NET-1', blob)
        self.assertIn('192.0.2.20', set(ADDRESS.findall(_blob(explanation('wireshark')))))
        nmap = explanation('nmap')
        self.assertIn('192.0.2.10', nmap['command_preview']['text'])
        self.assertIn('22/tcp', nmap['practice']['better_answer'])
        self.assertIn('192.0.2.20', explanation('wireshark')['practice']['better_answer'])
        for payload in all_explanations():
            found = set(ADDRESS.findall(_blob(payload)))
            self.assertTrue(found <= DOC_ADDRESSES)

    def test_learner_commands_and_targets_are_refused(self):
        for value in (
            None,
            '',
            ' nmap',
            'nmap\n',
            'NMAP',
            'nmap -sV 192.0.2.10',
            'strings -a sample.bin',
            'strings -a /etc/passwd',
            'tshark -i eth0',
            '192.0.2.10',
            'sample.bin',
            7,
            ['nmap'],
        ):
            self.assertIsNone(explanation(value))
        first = explanation('strings')
        first['execution_enabled'] = True
        self.assertIs(explanation('strings')['execution_enabled'], False)

    def test_text_does_not_claim_a_run_a_grade_or_permission(self):
        for payload in all_explanations():
            blob = _blob(payload).lower()
            for phrase in BANNED_PHRASES:
                self.assertNotIn(phrase, blob)
            self.assertIn('the tool was not started', blob)
            self.assertIn('q1 remains blocked', blob)
            self.assertIn('not permission to execute', blob)
            self.assertIn('walkthrough mark', blob)
            self.assertIn('study note', blob)
            self.assertIn('approval record', blob)
            self.assertIn('real system', payload['levels']['advanced']['not_permission'].lower())
            self.assertNotEqual(payload['practice']['better_answer'], payload['practice']['prompt'])

    def test_module_imports_no_runner(self):
        tree = ast.parse(MODULE_PATH.read_text(encoding='utf-8'))
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {'eval', 'exec', 'compile', '__import__'})
        self.assertEqual(imported, ['kali_curriculum'])
        for name in imported:
            pieces = set(name.split('.'))
            self.assertFalse(pieces & FORBIDDEN_IMPORTS)
        self.assertNotIn('subprocess', MODULE_PATH.read_text(encoding='utf-8').split('from .kali_curriculum import', 1)[0])

    def test_native_q1_stays_refused_on_this_host(self):
        from mycyberai.tutor.q1_native import Native
        # Exercise the non-Windows boundary explicitly on every test host.
        # Mock the module's os reference, never global os.name or native APIs.
        from types import SimpleNamespace
        from unittest.mock import patch
        with patch('mycyberai.tutor.q1_native.os', SimpleNamespace(name='posix')):
            with self.assertRaises(PermissionError) as caught:
                Native()
        self.assertEqual(str(caught.exception), 'Windows Q1 unavailable')

    def test_windows_native_constructor_only_binds_mocked_integrity(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from mycyberai.tutor.q1_native import Native
        security = SimpleNamespace(k=object(), a=object(), close=Mock())
        with patch('mycyberai.tutor.q1_native.os', SimpleNamespace(name='nt')):
            with patch('deployment.teacher_candidate.windows_integrity.WindowsIntegrity', return_value=security) as factory:
                native = Native()
        factory.assert_called_once_with()
        self.assertIs(native.k, security.k)
        self.assertIs(native.a, security.a)
        security.close.assert_not_called()


class StudyPointTests(unittest.TestCase):
    def test_fourteen_points_stay_pinned_and_incomplete(self):
        coverage = COVERAGE_PATH.read_text(encoding='utf-8')
        titles = [title for _point_id, title in STUDY_POINT_ORDER]
        self.assertEqual(len(titles), 14)
        self.assertEqual(list(STUDY_GAPS), [point_id for point_id, _title in STUDY_POINT_ORDER])
        catalog = {tool['id']: tool for tool in TOOLS}
        self.assertEqual(catalog['nmap']['example'], 'nmap --help')
        self.assertEqual(catalog['wireshark']['example'], 'tshark -r lab.pcap -c 10')
        self.assertEqual(coverage.count('| None | No |'), 7)
        self.assertIn('None of the seven tools is live-eligible.', coverage)
        self.assertNotIn('eligible | Yes', coverage)
        self.assertNotIn('verified | Yes', coverage)
        previews = {entry['id']: entry['command_preview'] for entry in TRACK}
        for payload in all_explanations():
            points = payload['study_points']
            self.assertEqual([point['id'] for point in points], [point_id for point_id, _title in STUDY_POINT_ORDER])
            self.assertEqual([point['title'] for point in points], titles)
            blob = _blob(payload)
            for point_id, title in STUDY_POINT_ORDER:
                self.assertIn(title, coverage)
                self.assertIn(STUDY_GAPS[point_id], coverage)
            for point in points:
                self.assertEqual(point['still_missing'], STUDY_GAPS[point['id']])
                self.assertIn(previews[payload['id']], point['text'])
                self.assertIn('The tool was not started.', point['text'])
                self.assertNotIn('score', point)
                self.assertNotIn('status', point)
                self.assertNotIn('grade', point)
            by_id = {point['id']: point for point in points}
            self.assertIn(catalog[payload['id']]['docs'], by_id['sources']['text'])
            self.assertIn('does not install', by_id['install_and_dependencies']['text'])
            self.assertIn('not legal advice', by_id['legal_and_ethical']['text'])
            self.assertIn(payload['practice']['prompt'], by_id['exercises']['text'])
            self.assertIn(payload['practice']['follow_up'], by_id['exercises']['text'])
            self.assertIn(payload['practice']['follow_up_answer'], by_id['exercises']['text'])
            self.assertIn('no score', by_id['exercises']['text'])
            self.assertNotEqual(payload['practice']['follow_up'], payload['practice']['follow_up_answer'])
            for line in payload['simulated_output']['lines']:
                self.assertIn(line['line'], by_id['output_and_errors']['text'])
            for mistake in payload['mistakes']:
                self.assertIn(mistake, by_id['mistakes_and_troubleshooting']['text'])
            for token in payload['command_preview']['tokens']:
                self.assertIn(token['token'], by_id['syntax_and_flags']['text'])
            for raw in re.findall(r'https://[^\s\"\'<>)]+', blob):
                self.assertIn(raw.rstrip('.,'), coverage)
        nmap = explanation('nmap')
        wireshark = explanation('wireshark')
        ghidra = explanation('ghidra')
        self.assertEqual(nmap['command_preview']['text'], 'nmap -sV 192.0.2.10')
        self.assertIn('nmap --help', _blob(nmap))
        self.assertNotEqual(nmap['command_preview']['text'], catalog['nmap']['example'])
        self.assertEqual(wireshark['command_preview']['text'], 'tshark -r lab.pcap -c 2')
        self.assertIn('tshark -r lab.pcap -c 10', _blob(wireshark))
        self.assertNotEqual(wireshark['command_preview']['text'], catalog['wireshark']['example'])
        self.assertIs(ghidra['command_preview']['shell_command'], False)
        self.assertIn('screen description', _blob(ghidra).lower())
        self.assertNotIn('nmap --help', _blob(explanation('strings')))
        self.assertNotIn('tshark -r lab.pcap -c 10', _blob(explanation('strings')))


def _NOTES_IDS():
    tree = ast.parse(MODULE_PATH.read_text(encoding='utf-8'))
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) or not isinstance(node, ast.Assign):
            continue
        if any(isinstance(target, ast.Name) and target.id == '_NOTES' for target in node.targets):
            return list(node.value.keys)
    raise AssertionError('teaching notes dict was not found')


if __name__ == '__main__':
    unittest.main()

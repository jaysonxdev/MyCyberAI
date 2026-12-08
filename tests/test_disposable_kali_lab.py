"""Offline mock of a disposable lab. Nothing here talks to Kali.

The mock refuses policy and isolation failures, refuses new work while its
stop flag is set, and marks an overrun clock as failed and destroyed. It does
not open a socket, start a process, call the laboratory emergency path, or
write a live row. The execution_audit checks are not loosened.
"""
import ast
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

from mycyberai.config import Settings
from mycyberai.disposable_lab_mock import (
    FLAGS, ISOLATION_CHECKS, LABEL, POSITIONAL, PREVIEW, PROGRAM, Q1,
    TEMPLATE_ID, TIMEOUT_SECONDS, MockLab,
)
from mycyberai.kali_curriculum import tool_card
from mycyberai.simulated_authorization import ensure
from mycyberai.storage import Store


ROOT = Path(__file__).resolve().parents[1]
MOCK_PATH = ROOT / 'mycyberai' / 'disposable_lab_mock.py'
PLAN_PATH = ROOT / 'DISPOSABLE_KALI_LAB.md'
FORBIDDEN_IMPORTS = {
    'subprocess', 'socket', 'paramiko', 'docker', 'os',
    'mycyberai.laboratory', 'mycyberai.laboratory.service',
    'mycyberai.tutor.q1_native', 'lab_runner', 'lab_runner.agent',
    'lab_runner.process',
}


def _bound():
    return {
        'template_id': TEMPLATE_ID,
        'program': PROGRAM,
        'flags': FLAGS,
        'positionals': POSITIONAL,
    }


def _isolated(**overrides):
    report = {name: True for name in ISOLATION_CHECKS}
    report.update(overrides)
    return report


def _imports(path):
    tree = ast.parse(path.read_text(encoding='utf-8'))
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.append(node.module)
    return found


class DisposableLabMockTests(unittest.TestCase):
    def test_bound_preview_matches_the_curriculum_card(self):
        card = tool_card('strings')
        self.assertEqual(card['command_preview']['text'], 'strings -a sample.bin')
        self.assertEqual(PREVIEW, card['command_preview']['text'])
        self.assertEqual(card['risk']['class'], 'static_read')
        self.assertFalse(card['risk']['live_assessment'])
        self.assertTrue(card['command_preview']['shell_command'])
        self.assertIn('sample.bin', card['command_preview']['text'])
        self.assertFalse(card['execution_enabled'])
        self.assertFalse(card['native_execution'])
        self.assertTrue(card['simulation'])

    def test_unknown_command_extra_target_and_extra_flag_are_refused(self):
        lab = MockLab()
        unknown = lab.submit({
            'template_id': 'nmap',
            'program': 'nmap',
            'flags': ('-sV',),
            'positionals': ('192.0.2.10',),
        }, _isolated())
        self.assertEqual(unknown['outcome'], 'refusal')
        self.assertEqual(unknown['reason'], 'unknown_command')
        self.assertEqual(unknown['template_id'], 'rejected')
        self.assertEqual(unknown['cleanup'], 'not_needed')
        self.assertEqual(unknown['environment_state'], 'absent')
        self.assertEqual(lab.environments, {})

        extra_flag = lab.submit({
            'template_id': TEMPLATE_ID,
            'program': PROGRAM,
            'flags': ('-a', '-n'),
            'positionals': POSITIONAL,
        }, _isolated())
        self.assertEqual(extra_flag['reason'], 'extra_flag')
        self.assertEqual(extra_flag['outcome'], 'refusal')
        self.assertNotIn('-n', str(extra_flag))

        different_flag = lab.submit(dict(_bound(), flags=('-v',)), _isolated())
        self.assertEqual(different_flag['reason'], 'extra_flag')

        listed = lab.submit(dict(_bound(), flags=['-a']), _isolated())
        self.assertEqual(listed['reason'], 'extra_flag')

        extra_positional = lab.submit(
            dict(_bound(), positionals=('sample.bin', 'other.bin')), _isolated())
        self.assertEqual(extra_positional['reason'], 'extra_target')
        self.assertNotIn('other.bin', str(extra_positional))

        target_field = lab.submit(dict(_bound(), target='sample.bin'), _isolated())
        self.assertEqual(target_field['reason'], 'extra_target')

        raw = lab.submit(dict(_bound(), command='strings -a sample.bin; id'), _isolated())
        self.assertEqual(raw['reason'], 'raw_shell')
        self.assertFalse(raw['submitted_text_stored'])
        self.assertNotIn(';', str(raw))
        self.assertNotIn('sample.bin; id', str(raw))

        held = lab.submit(_bound(), _isolated())
        self.assertEqual(held['reason'], 'execution_not_enabled')
        self.assertEqual(held['mock_status'], 'not_run')
        self.assertEqual(held['preview'], PREVIEW)
        self.assertEqual(held['cleanup'], 'destroyed')
        self.assertEqual(held['ran'], 0)
        self.assertFalse(held['authorizes_command'])
        for row in lab.ledger:
            self._assert_closed(row)

    def test_isolation_failure_refuses_and_destroys_the_mock_environment(self):
        lab = MockLab()
        report = _isolated(network_isolated=False, no_route_to_owner_lan=False)
        refused = lab.submit(_bound(), report)
        self.assertEqual(refused['outcome'], 'refusal')
        self.assertEqual(refused['reason'], 'isolation_failure')
        self.assertEqual(refused['mock_status'], 'refused')
        self.assertEqual(refused['cleanup'], 'destroyed')
        self.assertEqual(refused['environment_state'], 'destroyed')
        self.assertIn('network_isolated', refused['failed_checks'])
        self.assertIn('no_route_to_owner_lan', refused['failed_checks'])
        self.assertEqual(lab.environments, {'mock-env-1': 'destroyed'})
        self.assertNotIn('running', lab.environments.values())
        self.assertFalse(refused['contacted_host'])
        self.assertEqual(refused['sockets_opened'], 0)
        self.assertEqual(lab.sockets_opened, 0)
        self.assertEqual(lab.subprocesses_started, 0)
        missing = lab.submit(_bound(), None)
        self.assertEqual(missing['reason'], 'isolation_failure')
        self.assertEqual(set(ISOLATION_CHECKS), set(missing['failed_checks']))
        self._assert_closed(refused)
        self._assert_closed(missing)

    def test_emergency_stop_refuses_new_work_without_the_laboratory_path(self):
        before = set(sys.modules)
        lab = MockLab()
        stopped = lab.engage_stop()
        self.assertEqual(stopped['outcome'], 'stop')
        self.assertEqual(stopped['reason'], 'engaged')
        self.assertTrue(lab.emergency_stop)
        self.assertFalse(stopped['laboratory_emergency_called'])
        self.assertFalse(stopped['host_kill_invoked'])
        self.assertFalse(lab.laboratory_emergency_called)
        self.assertFalse(lab.host_kill_invoked)
        blocked = lab.submit(_bound(), _isolated())
        self.assertEqual(blocked['reason'], 'emergency_stop')
        self.assertEqual(blocked['outcome'], 'refusal')
        self.assertEqual(blocked['ran'], 0)
        self.assertEqual(blocked['environment_state'], 'absent')
        self.assertEqual(lab.environments, {})
        clock = lab.simulate_overrun(31)
        self.assertEqual(clock['reason'], 'emergency_stop')
        self.assertEqual(lab.environments, {})
        loaded = set(sys.modules) - before
        self.assertFalse(any(
            'laboratory' in name or name.startswith('lab_runner') or name in {'subprocess', 'socket', 'paramiko'}
            or 'q1_native' in name
            for name in loaded
        ))
        from mycyberai.laboratory.service import Laboratory
        calls = {'n': 0}

        def _forbidden(self):
            calls['n'] += 1
            raise AssertionError('laboratory emergency must not be called')

        original = Laboratory.emergency
        Laboratory.emergency = _forbidden
        try:
            again = lab.submit(_bound(), _isolated())
            self.assertEqual(again['reason'], 'emergency_stop')
            released = lab.release_stop()
        finally:
            Laboratory.emergency = original
        self.assertEqual(calls['n'], 0)
        self.assertEqual(released['reason'], 'released')
        self.assertFalse(lab.emergency_stop)
        self.assertEqual(released['ran'], 0)
        after = lab.submit(_bound(), _isolated())
        self.assertEqual(after['reason'], 'execution_not_enabled')
        self.assertEqual(after['ran'], 0)
        self.assertFalse(after['authorizes_command'])
        self.assertEqual(calls['n'], 0)
        for row in lab.ledger:
            self._assert_closed(row)

    def test_overrun_is_failed_and_cleaned_up_without_contacting_a_host(self):
        lab = MockLab()
        failed = lab.simulate_overrun(31)
        self.assertEqual(failed['outcome'], 'mock_timeout')
        self.assertEqual(failed['reason'], 'overrun')
        self.assertEqual(failed['mock_status'], 'failed')
        self.assertEqual(failed['cleanup'], 'destroyed')
        self.assertEqual(failed['environment_state'], 'destroyed')
        self.assertEqual(failed['elapsed_seconds'], 31)
        self.assertFalse(failed['contacted_host'])
        self.assertFalse(failed['host_contact_attempted'])
        self.assertEqual(failed['sockets_opened'], 0)
        self.assertEqual(failed['subprocesses_started'], 0)
        self.assertEqual(lab.environments, {'mock-env-1': 'destroyed'})
        self.assertFalse(failed['timeout_armed'])
        self.assertEqual(failed['timeout_status'], 'NOT_ARMED')
        self.assertEqual(failed['timeout_seconds'], TIMEOUT_SECONDS)
        self.assertNotEqual(failed['timeout_status'], 'TIMED_OUT')
        self.assertNotIn('TIMED_OUT', failed.values())
        self._assert_closed(failed)
        within = lab.simulate_overrun(TIMEOUT_SECONDS)
        self.assertEqual(within['reason'], 'execution_not_enabled')
        self.assertEqual(within['mock_status'], 'not_run')
        self.assertEqual(within['ran'], 0)
        self.assertEqual(within['cleanup'], 'destroyed')
        malformed = lab.simulate_overrun(True)
        self.assertEqual(malformed['reason'], 'malformed_clock')
        self.assertEqual(malformed['environment_state'], 'absent')

    def test_mock_refusals_stay_closed_and_the_real_audit_still_rejects_live(self):
        lab = MockLab()
        lab.submit({'template_id': 'yara', 'program': 'yara', 'flags': FLAGS, 'positionals': POSITIONAL}, _isolated())
        lab.submit(_bound(), _isolated(filesystem_bounded=False))
        lab.simulate_overrun(45)
        self.assertGreaterEqual(len(lab.ledger), 3)
        for row in lab.ledger:
            self._assert_closed(row)
            self.assertNotEqual(row['label'], 'LIVE')
            self.assertNotEqual(row['outcome'], 'ran')
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = str(Path(temp.name) / 'audit.sqlite3')
        store = Store(path)
        ensure(store)
        with store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM execution_audit').fetchone()[0], 0)
            for label, ran, execution_enabled, native_execution, q1 in (
                ('LIVE', 0, 0, 0, 'BLOCKED'),
                ('SIMULATED', 1, 0, 0, 'BLOCKED'),
                ('SIMULATED', 0, 1, 0, 'BLOCKED'),
                ('SIMULATED', 0, 0, 1, 'BLOCKED'),
                ('SIMULATED', 0, 0, 0, 'OPEN'),
            ):
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute(
                        '''INSERT INTO execution_audit
                           (template_id, digest, outcome, reason, label, timeout_seconds,
                            emergency_stop, ran, execution_enabled, native_execution, q1)
                           VALUES ('strings','unbound','refusal','no',?,?,0,?,?,?,?)''',
                        (label, TIMEOUT_SECONDS, ran, execution_enabled, native_execution, q1))
            self.assertEqual(db.execute('SELECT count(*) FROM execution_audit').fetchone()[0], 0)
        source = (ROOT / 'mycyberai' / 'simulated_authorization.py').read_text(encoding='utf-8')
        self.assertIn("CHECK (label = 'SIMULATED')", source)
        self.assertIn('CHECK (ran = 0)', source)
        self.assertIn('CHECK (execution_enabled = 0)', source)
        self.assertIn('CHECK (native_execution = 0)', source)
        self.assertIn("CHECK (q1 = 'BLOCKED')", source)
        self.assertNotIn('disposable_lab_mock', (ROOT / 'mycyberai' / 'api.py').read_text(encoding='utf-8'))

    def test_mock_source_does_not_reach_a_host_or_enable_a_flag(self):
        imported = _imports(MOCK_PATH)
        self.assertFalse(any(name in FORBIDDEN_IMPORTS or name.split('.')[0] in FORBIDDEN_IMPORTS for name in imported))
        source = MOCK_PATH.read_text(encoding='utf-8')
        self.assertNotIn('execution_enabled = True', source)
        self.assertNotIn('native_execution = True', source)
        self.assertNotIn('MYCYBERAI_LAB_ENABLED', source)
        self.assertNotIn('MYCYBERAI_KALI_SSH_ENABLED', source)
        self.assertNotIn('MYCYBERAI_LIVE_TEACHER_ENABLED', source)
        self.assertNotIn('import subprocess', source)
        self.assertNotIn('import socket', source)
        self.assertNotIn('paramiko', source)
        self.assertNotIn('q1_native', source)
        for name in ('MYCYBERAI_LAB_ENABLED', 'MYCYBERAI_KALI_SSH_ENABLED', 'MYCYBERAI_LIVE_TEACHER_ENABLED'):
            self.assertNotEqual(os.environ.get(name), '1')
        settings = Settings()
        self.assertFalse(settings.lab_enabled)
        self.assertFalse(settings.kali_ssh_enabled)
        self.assertFalse(settings.live_teacher_enabled)

    def test_plan_states_the_package_is_not_approved(self):
        text = PLAN_PATH.read_text(encoding='utf-8')
        self.assertGreaterEqual(text.count('does not authorize a real command'), 4)
        self.assertIn('strings -a sample.bin', text)
        self.assertIn('static_read', text)
        self.assertIn('192.0.2.0/24', text)
        self.assertIn('NOT_ARMED', text)
        self.assertIn('execution_audit', text)
        self.assertIn('This package is not approved.', text)
        self.assertIn(
            'No command may run until the owner approves that exact package after the safety checks pass.',
            text)
        self.assertIn('Phase C', text)
        self.assertIn('Phase D', text)
        self.assertIn('Phase E', text)
        self.assertNotRegex(text, r'\b192\.168\.\d{1,3}\.\d{1,3}\b')
        self.assertNotRegex(text, r'\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b')
        self.assertNotRegex(text, r'\b172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}\b')
        self.assertNotIn('execution_enabled = True', text)
        self.assertNotIn('native_execution = True', text)
        policy = (ROOT / 'CLOUD_TEST_POLICY.md').read_text(encoding='utf-8')
        self.assertNotIn('test_disposable_kali_lab', policy)

    def _assert_closed(self, row):
        self.assertEqual(row['label'], LABEL)
        self.assertEqual(row['label'], 'MOCK')
        self.assertNotEqual(row['label'], 'LIVE')
        self.assertEqual(row['ran'], 0)
        self.assertIs(row['execution_enabled'], False)
        self.assertIs(row['native_execution'], False)
        self.assertEqual(row['q1'], Q1)
        self.assertEqual(row['q1'], 'BLOCKED')
        self.assertFalse(row['timeout_armed'])
        self.assertEqual(row['timeout_status'], 'NOT_ARMED')
        self.assertFalse(row['authorizes_command'])
        self.assertFalse(row['contacted_host'])
        self.assertFalse(row['laboratory_emergency_called'])
        self.assertFalse(row['host_kill_invoked'])


if __name__ == '__main__':
    unittest.main()

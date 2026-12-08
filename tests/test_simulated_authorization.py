"""Fixture tests for simulated authorization infrastructure.

No process, socket, SSH client, laboratory stop, or model call is part of this
module. Approvals and refusals are records. Nothing runs.
"""
import ast
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.catalog import TOOLS
from mycyberai.config import Settings
from mycyberai.kali_curriculum import tool_card
from mycyberai.simulated_authorization import (
    AUDIT_LIMIT, TIMEOUT_SECONDS, append_audit, bound_material, preview_digest,
)
from mycyberai.storage import Store
from mycyberai.tutor.q1_native import Native


class FakeModel:
    received = None

    async def status(self):
        return True

    async def stream(self, messages):
        self.received = messages
        yield 'unused'


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / 'authorization.sqlite3')
        self.model = FakeModel()
        self.client = TestClient(create_app(Settings(database=self.path), self.model))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def digest(self, tool_id):
        return self.client.get('/api/authorization/simulated/templates/' + tool_id).json()['digest']

    def attempt(self, payload):
        return self.client.post('/api/authorization/simulated/attempts', json=payload)

    def test_preview_shows_the_fixed_template_and_digest(self):
        index = self.client.get('/api/authorization/simulated').json()
        self.assertEqual(index['status'], 'AUTHORIZATION_INFRASTRUCTURE_ONLY')
        self.assertFalse(index['execution_enabled'])
        self.assertFalse(index['native_execution'])
        self.assertEqual(index['q1'], 'BLOCKED')
        self.assertTrue(index['simulation'])
        self.assertEqual(index['label'], 'SIMULATED')
        self.assertIn('Nothing starts a process, opens a socket, reads a host file for a demo, or sends a packet.', index['disclosure'])
        self.assertEqual(index['timeout_seconds'], 30)
        self.assertFalse(index['timeout_armed'])
        self.assertEqual(index['timeout_status'], 'NOT_ARMED')
        self.assertFalse(index['emergency_stop'])
        self.assertFalse(index['emergency_stop_calls_laboratory'])
        self.assertFalse(index['host_kill_invoked'])
        self.assertFalse(index['ran'])
        self.assertFalse(index['executed'])
        self.assertEqual(
            [item['template_id'] for item in index['templates']],
            ['strings', 'yara', 'binwalk', 'ghidra', 'volatility', 'wireshark', 'nmap'])
        self.assertEqual({item['template_id'] for item in index['templates']}, {tool['id'] for tool in TOOLS})
        self.assertEqual(len(index['templates']), 7)
        self.assertNotIn('scaffold', {item['template_id'] for item in index['templates']})
        digests = set()
        for tool in TOOLS:
            shown = self.client.get('/api/authorization/simulated/templates/' + tool['id'])
            self.assertEqual(shown.status_code, 200, shown.text)
            body = shown.json()
            card = tool_card(tool['id'])
            self.assertEqual(body['preview']['text'], card['command_preview']['text'])
            self.assertEqual(body['preview']['label'], 'SIMULATED EXAMPLE - not executed')
            self.assertEqual(body['kind'], 'screen' if tool['id'] == 'ghidra' else 'command')
            self.assertEqual(body['digest'], preview_digest(tool['id']))
            material = bound_material(tool['id'])
            encoded = json.dumps(material, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
            self.assertEqual(body['digest'], hashlib.sha256(encoded.encode('ascii')).hexdigest())
            self.assertEqual(material['preview'], card['command_preview']['text'])
            self.assertEqual(material['timeout_seconds'], TIMEOUT_SECONDS)
            self.assertGreaterEqual(TIMEOUT_SECONDS, 1)
            self.assertLessEqual(TIMEOUT_SECONDS, 60)
            self.assertEqual(len(body['digest']), 64)
            digests.add(body['digest'])
            self.assertFalse(body['timeout_armed'])
            self.assertFalse(body['executed'])
            self.assertEqual(body['q1'], 'BLOCKED')
        self.assertEqual(len(digests), 7)
        nmap = self.client.get('/api/authorization/simulated/templates/nmap').json()
        self.assertIn('192.0.2.10', nmap['preview']['text'])
        self.assertEqual(nmap['preview']['text'], tool_card('nmap')['command_preview']['text'])
        ghidra = self.client.get('/api/authorization/simulated/templates/ghidra').json()
        self.assertEqual(ghidra['kind'], 'screen')
        self.assertIn('Ghidra', ghidra['preview']['text'])
        self.assertEqual(self.client.get('/api/authorization/simulated/templates/unknown').status_code, 404)
        self.assertEqual(self.client.get('/api/authorization/simulated/audit').json()['events'], [])
        catalog = self.client.get('/api/tools').json()
        self.assertFalse(catalog['execution_enabled'])
        self.assertEqual(len(catalog['tools']), 7)
        self.assertIsNone(self.model.received)

    def test_unapproved_request_is_audited_as_a_refusal(self):
        digest = self.digest('yara')
        refused = self.attempt({'template_id': ' yara ', 'digest': digest, 'action': 'request'})
        self.assertEqual(refused.status_code, 403, refused.text)
        body = refused.json()
        self.assertEqual(body['outcome'], 'refusal')
        self.assertEqual(body['reason'], 'unapproved')
        self.assertFalse(body['ran'])
        self.assertFalse(body['executed'])
        self.assertFalse(body['execution_enabled'])
        self.assertFalse(body['native_execution'])
        self.assertEqual(body['q1'], 'BLOCKED')
        self.assertEqual(body['status'], 'AUTHORIZATION_INFRASTRUCTURE_ONLY')
        self.assertEqual(body['label'], 'SIMULATED')
        self.assertTrue(body['recorded'])
        self.assertIn('Nothing ran.', body['message'])
        audit = self.client.get('/api/authorization/simulated/audit').json()
        self.assertEqual(audit['separate_from'], ['lesson_notes', 'lesson_activity', 'lesson_study_state'])
        self.assertEqual(len(audit['events']), 1)
        self.assertEqual(audit['events'][0]['outcome'], 'refusal')
        self.assertEqual(audit['events'][0]['template_id'], 'yara')
        self.assertNotEqual(audit['events'][0]['outcome'], 'run')
        progress = self.client.get('/api/learning/progress').json()
        self.assertEqual(progress['note_count'], 0)
        self.assertEqual(progress['opened_count'], 0)
        self.assertEqual(self.client.get('/api/learning/history').json()['events'], [])
        self.assertEqual(self.client.get('/api/learning/notes').json()['notes'], [])
        with Store(self.path).connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM lesson_notes').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM lesson_activity').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM execution_audit').fetchone()[0], 1)
        self.assertIsNone(self.model.received)

    def test_approved_request_still_does_not_execute(self):
        digest = self.digest('strings')
        approved = self.attempt({'template_id': 'strings', 'digest': digest, 'action': 'approve'})
        self.assertEqual(approved.status_code, 200, approved.text)
        body = approved.json()
        self.assertEqual(body['outcome'], 'approval_recorded')
        self.assertEqual(body['reason'], 'digest_matches_fixed_preview')
        self.assertFalse(body['ran'])
        self.assertFalse(body['executed'])
        self.assertFalse(body['execution_enabled'])
        self.assertFalse(body['native_execution'])
        self.assertEqual(body['preview']['text'], tool_card('strings')['command_preview']['text'])
        self.assertEqual(body['preview']['label'], 'SIMULATED EXAMPLE - not executed')
        self.assertIn('Nothing ran.', body['message'])
        requested = self.attempt({'template_id': 'strings', 'digest': digest, 'action': 'request'})
        self.assertEqual(requested.status_code, 403, requested.text)
        refusal = requested.json()
        self.assertEqual(refusal['outcome'], 'refusal')
        self.assertEqual(refusal['reason'], 'execution_not_enabled')
        self.assertFalse(refusal['ran'])
        self.assertFalse(refusal['executed'])
        self.assertFalse(refusal['execution_enabled'])
        self.assertEqual(refusal['q1'], 'BLOCKED')
        looking = self.attempt({
            'template_id': 'strings', 'digest': digest, 'action': 'request', 'approved': True,
        })
        self.assertEqual(looking.status_code, 422, looking.text)
        self.assertEqual(looking.json()['reason'], 'extra_field')
        self.assertFalse(looking.json()['executed'])
        self.assertNotIn('SENTINEL', looking.text)
        mismatched = self.attempt({
            'template_id': 'strings', 'digest': 'a' * 64, 'action': 'approve',
        })
        self.assertEqual(mismatched.status_code, 403)
        self.assertEqual(mismatched.json()['reason'], 'digest_mismatch')
        self.assertFalse(mismatched.json()['executed'])
        unknown = self.attempt({'template_id': 'eighth', 'digest': digest, 'action': 'request'})
        self.assertEqual(unknown.status_code, 403)
        self.assertEqual(unknown.json()['reason'], 'unknown_template')
        self.assertEqual(unknown.json()['template_id'], 'eighth')
        self.assertNotIn('eighth', {tool['id'] for tool in TOOLS})
        messy = self.attempt({'template_id': 'SENTINEL_TOOL', 'digest': digest, 'action': 'request'})
        self.assertEqual(messy.status_code, 403)
        self.assertEqual(messy.json()['template_id'], 'rejected')
        self.assertNotIn('SENTINEL_TOOL', messy.text)
        outcomes = [event['outcome'] for event in self.client.get('/api/authorization/simulated/audit').json()['events']]
        self.assertEqual(outcomes.count('approval_recorded'), 1)
        self.assertTrue(all(outcome in {'refusal', 'approval_recorded', 'stop'} for outcome in outcomes))
        self.assertNotIn('run', outcomes)
        self.assertNotIn('executed', outcomes)
        self.assertIsNone(self.model.received)

    def test_command_fields_are_rejected_and_not_stored(self):
        digest = self.digest('nmap')
        payloads = (
            {'command': 'SENTINEL_COMMAND'},
            {'argv': ['SENTINEL_ARGV']},
            {'shell': 'SENTINEL_SHELL'},
            {'cmd': 'SENTINEL_CMD'},
            {'timeout_seconds': 1},
            {'target': '192.0.2.10'},
        )
        for extra in payloads:
            response = self.attempt({'template_id': 'nmap', 'digest': digest, 'action': 'approve', **extra})
            self.assertEqual(response.status_code, 422, response.text)
            self.assertEqual(response.json()['reason'], 'command_field')
            self.assertEqual(response.json()['outcome'], 'refusal')
            self.assertFalse(response.json()['ran'])
            self.assertFalse(response.json()['executed'])
            self.assertEqual(response.json()['timeout_seconds'], 30)
            self.assertFalse(response.json()['timeout_armed'])
            self.assertNotIn('SENTINEL', response.text)
        sneaky = self.attempt({
            'template_id': 'nmap', 'digest': digest, 'action': 'SENTINEL_ACTION',
        })
        self.assertEqual(sneaky.status_code, 403)
        self.assertEqual(sneaky.json()['reason'], 'unknown_action')
        self.assertNotIn('SENTINEL_ACTION', sneaky.text)
        stopped = self.client.post('/api/authorization/simulated/emergency-stop', json={
            'engaged': True, 'command': 'SENTINEL_STOP',
        })
        self.assertEqual(stopped.status_code, 422, stopped.text)
        self.assertEqual(stopped.json()['reason'], 'command_field')
        self.assertNotIn('SENTINEL_STOP', stopped.text)
        self.assertFalse(self.client.get('/api/authorization/simulated').json()['emergency_stop'])
        paths = [path for path in self.client.get('/openapi.json').json()['paths'] if path.startswith('/api/authorization/')]
        self.assertEqual(sorted(paths), [
            '/api/authorization/simulated',
            '/api/authorization/simulated/attempts',
            '/api/authorization/simulated/audit',
            '/api/authorization/simulated/emergency-stop',
            '/api/authorization/simulated/templates/{template_id}',
        ])
        for path in paths:
            self.assertNotIn('execute', path)
            self.assertNotIn('command', path)
        with Store(self.path).connect() as db:
            blob = '\n'.join(row[0] for row in db.execute('SELECT reason || digest || template_id FROM execution_audit'))
        self.assertNotIn('SENTINEL', blob)
        outcomes = [event['outcome'] for event in self.client.get('/api/authorization/simulated/audit').json()['events']]
        self.assertNotIn('approval_recorded', outcomes)
        self.assertTrue(all(outcome == 'refusal' for outcome in outcomes))
        still = self.attempt({'template_id': 'nmap', 'digest': digest, 'action': 'request'})
        self.assertEqual(still.json()['reason'], 'unapproved')
        self.assertIsNone(self.model.received)

    def test_timeout_and_emergency_stop_do_not_run_or_call_laboratory(self):
        self.assertFalse(self.client.get('/api/lab/dashboard').json()['kill_switch'])
        digest = self.digest('binwalk')
        approved = self.attempt({'template_id': 'binwalk', 'digest': digest, 'action': 'approve'})
        self.assertEqual(approved.status_code, 200, approved.text)
        ignored = self.client.post('/api/authorization/simulated/emergency-stop', json={'engaged': 1})
        self.assertEqual(ignored.status_code, 422, ignored.text)
        self.assertFalse(self.client.get('/api/authorization/simulated').json()['emergency_stop'])
        engaged = self.client.post('/api/authorization/simulated/emergency-stop', json={'engaged': True})
        self.assertEqual(engaged.status_code, 200, engaged.text)
        body = engaged.json()
        self.assertEqual(body['outcome'], 'stop')
        self.assertTrue(body['emergency_stop'])
        self.assertTrue(body['changed'])
        self.assertFalse(body['ran'])
        self.assertFalse(body['executed'])
        self.assertFalse(body['host_kill_invoked'])
        self.assertFalse(body['emergency_stop_calls_laboratory'])
        self.assertEqual(body['timeout_seconds'], 30)
        self.assertFalse(body['timeout_armed'])
        self.assertEqual(body['timeout_status'], 'NOT_ARMED')
        self.assertIn('No laboratory or host kill path was called.', body['message'])
        again = self.client.post('/api/authorization/simulated/emergency-stop', json={'engaged': True})
        self.assertEqual(again.json()['outcome'], 'unchanged')
        self.assertFalse(again.json()['recorded'])
        self.assertFalse(self.client.get('/api/lab/dashboard').json()['kill_switch'])
        with Store(self.path).connect() as db:
            self.assertEqual(db.execute('SELECT killed FROM intel_control WHERE id=1').fetchone()[0], 0)
            events = [row[0] for row in db.execute('SELECT event FROM intel_audit')]
        self.assertNotIn('kill_switch_on', events)
        blocked = self.attempt({'template_id': 'binwalk', 'digest': digest, 'action': 'request'})
        self.assertEqual(blocked.status_code, 403)
        self.assertEqual(blocked.json()['reason'], 'emergency_stop')
        self.assertFalse(blocked.json()['executed'])
        other = self.attempt({'template_id': 'strings', 'digest': self.digest('strings'), 'action': 'approve'})
        self.assertEqual(other.json()['reason'], 'emergency_stop')
        self.assertNotEqual(other.json()['outcome'], 'approval_recorded')
        preview = self.client.get('/api/authorization/simulated/templates/binwalk').json()
        self.assertTrue(preview['emergency_stop'])
        self.assertEqual(preview['timeout_seconds'], 30)
        self.assertFalse(preview['timeout_armed'])
        self.assertFalse(preview['executed'])
        self.assertEqual(preview['preview']['text'], tool_card('binwalk')['command_preview']['text'])
        released = self.client.post('/api/authorization/simulated/emergency-stop', json={'engaged': False})
        self.assertEqual(released.status_code, 200, released.text)
        self.assertFalse(released.json()['emergency_stop'])
        self.assertFalse(released.json()['executed'])
        self.assertIn('Nothing starts.', released.json()['message'])
        after = self.attempt({'template_id': 'binwalk', 'digest': digest, 'action': 'request'})
        self.assertEqual(after.status_code, 403)
        self.assertEqual(after.json()['reason'], 'execution_not_enabled')
        self.assertFalse(after.json()['executed'])
        self.assertFalse(self.client.get('/api/lab/dashboard').json()['kill_switch'])
        stops = [event for event in self.client.get('/api/authorization/simulated/audit').json()['events'] if event['outcome'] == 'stop']
        self.assertEqual(len(stops), 2)
        self.assertEqual({event['template_id'] for event in stops}, {'scaffold'})
        self.assertIsNone(self.model.received)

    def test_audit_is_append_only_separate_and_capped(self):
        digest = self.digest('volatility')
        self.attempt({'template_id': 'volatility', 'digest': digest, 'action': 'approve'})
        ident = self.client.post('/api/conversations', json={'mode': 'teacher'}).json()['id']
        self.assertIn(self.client.delete(f'/api/conversations/{ident}').status_code, (200, 204))
        self.assertEqual(self.client.get('/api/authorization/simulated/audit').json()['events'][0]['outcome'], 'approval_recorded')
        store = Store(self.path)
        with store.connect() as db:
            with self.assertRaises(sqlite3.Error) as updated:
                db.execute("UPDATE execution_audit SET reason='rewritten'")
            self.assertIn('append-only', str(updated.exception))
            with self.assertRaises(sqlite3.Error) as deleted:
                db.execute('DELETE FROM execution_audit')
            self.assertIn('append-only', str(deleted.exception))
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(
                    '''INSERT INTO execution_audit
                       (template_id, digest, outcome, reason, label, timeout_seconds,
                        emergency_stop, ran, execution_enabled, native_execution, q1)
                       VALUES ('volatility','unbound','run','no','SIMULATED',30,0,0,0,0,'BLOCKED')''')
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(
                    '''INSERT INTO execution_audit
                       (template_id, digest, outcome, reason, label, timeout_seconds,
                        emergency_stop, ran, execution_enabled, native_execution, q1)
                       VALUES ('volatility','unbound','refusal','no','SIMULATED',30,0,1,0,0,'BLOCKED')''')
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute(
                    '''INSERT INTO execution_audit
                       (template_id, digest, outcome, reason, label, timeout_seconds,
                        emergency_stop, ran, execution_enabled, native_execution, q1)
                       VALUES ('volatility','unbound','refusal','no','LIVE',30,0,0,0,0,'BLOCKED')''')
        with self.assertRaises(ValueError):
            append_audit(store, template_id='volatility', digest='unbound', outcome='run', reason='no')
        self.assertEqual(len(store_audit_ids(store)), 1)
        for _ in range(AUDIT_LIMIT - 1):
            append_audit(store, template_id='volatility', digest='unbound', outcome='refusal', reason='unapproved')
        self.assertEqual(len(store_audit_ids(store)), AUDIT_LIMIT)
        overflow = self.attempt({'template_id': 'volatility', 'digest': digest, 'action': 'request'})
        self.assertEqual(overflow.status_code, 409, overflow.text)
        self.assertEqual(overflow.json()['reason'], 'audit_full')
        self.assertEqual(overflow.json()['outcome'], 'refusal')
        self.assertFalse(overflow.json()['recorded'])
        self.assertFalse(overflow.json()['deleted'])
        self.assertFalse(overflow.json()['ran'])
        self.assertIn('Nothing was deleted', overflow.json()['message'])
        self.assertEqual(len(store_audit_ids(store)), AUDIT_LIMIT)
        blocked_stop = self.client.post('/api/authorization/simulated/emergency-stop', json={'engaged': True})
        self.assertEqual(blocked_stop.status_code, 409, blocked_stop.text)
        self.assertFalse(self.client.get('/api/authorization/simulated').json()['emergency_stop'])
        self.assertEqual(self.client.get('/api/learning/progress').json()['note_count'], 0)
        self.assertIsNone(self.model.received)

    def test_q1_stays_blocked_and_the_scaffold_cannot_execute(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from mycyberai.tutor import q1_native
        with patch('mycyberai.tutor.q1_native.os', SimpleNamespace(name='posix')):
            self.assertNotEqual(q1_native.os.name, 'nt')
            with self.assertRaises(PermissionError) as caught:
                Native()
        self.assertEqual(str(caught.exception), 'Windows Q1 unavailable')
        index = self.client.get('/api/authorization/simulated').json()
        self.assertEqual(index['q1'], 'BLOCKED')
        self.assertFalse(index['execution_enabled'])
        self.assertFalse(index['native_execution'])
        safety = self.client.get('/api/kali/curriculum/safety').json()
        self.assertEqual(safety['status'], 'DESIGN_ONLY')
        self.assertFalse(safety['execution_enabled'])
        self.assertFalse(safety['native_execution'])
        self.assertEqual(safety['q1'], 'BLOCKED')
        for key in ('approvals', 'audit_logs', 'timeouts', 'emergency_stop'):
            self.assertIn('authorization scaffold', safety[key])
        self.assertIn('30 second', safety['timeouts'])
        tree = ast.parse(Path('mycyberai/simulated_authorization.py').read_text(encoding='utf-8'))
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
            elif isinstance(node, ast.FunctionDef):
                names = [arg.arg for arg in node.args.args]
                self.assertFalse(set(names) & {'command', 'cmd', 'argv', 'shell'})
        self.assertFalse(any(name.split('.')[0] in {'subprocess', 'socket', 'paramiko', 'laboratory', 'os'} for name in imported))
        source = Path('mycyberai/api.py').read_text(encoding='utf-8')
        self.assertIn('authorization_router(store)', source)
        self.assertNotIn('authorization_router(laboratory', source)
        self.assertEqual(len(TOOLS), 7)
        self.assertIsNone(self.model.received)


def store_audit_ids(store):
    with store.connect() as db:
        return [row[0] for row in db.execute('SELECT id FROM execution_audit')]


if __name__ == '__main__':
    unittest.main()

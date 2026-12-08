"""Phase 3 stage 4: dashboard API routes and wiring (offline; in-process TestClient; FakeModel proves no model call)."""
import contextlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.lesson_quiz import QUESTIONS
from test_app import FakeModel

REPO = Path(__file__).resolve().parent.parent


class DashboardCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.model = FakeModel()
        self.app = create_app(Settings(database=str(Path(self.temp.name) / 'd.sqlite3')), self.model)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.db_file = Path(self.temp.name) / 'phase3_research.sqlite3'

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def get(self, path, **kwargs):
        return self.client.get('/api/phase3' + path, **kwargs)

    def post(self, path, body=None, **kwargs):
        return self.client.post('/api/phase3' + path, json=body, **kwargs)

    def ingest_all(self):
        return [self.post('/research/ingest', {'doc_id': a['doc_id']}) for a in self.get('/dashboard').json()['research']['approved']]


class ReadOnlyTests(DashboardCase):
    def test_fresh_dashboard_shape_and_no_database_created(self):
        response = self.get('/dashboard')
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(set(body['legend']), {'SIMULATED', 'OBSERVED', 'HEURISTIC'})
        self.assertEqual(len(body['research']['approved']), 7)
        self.assertFalse(any(a['ingested'] for a in body['research']['approved']))
        self.assertEqual((body['research']['documents'], body['research']['topics']), ([], []))
        self.assertEqual(len(body['learning']['tools']), 7)
        self.assertEqual(len(body['experiments']['templates']), 3)
        for flag in ('graded', 'mastery_claimed', 'execution_enabled', 'native_execution'):
            self.assertIs(body[flag], False)
        self.assertEqual(body['q1'], 'BLOCKED')
        self.assertFalse(self.db_file.exists(), 'reading must not create the research database')

    def test_every_get_route_is_read_only(self):
        conversation = self.client.post('/api/conversations', json={'teaching_level': 'beginner'}).json()['id']
        with contextlib.closing(sqlite3.connect(str(Path(self.temp.name) / 'd.sqlite3'))) as raw:
            def snapshot():
                return {t: raw.execute('SELECT COUNT(*) FROM "%s"' % t).fetchone()[0] for (t,) in raw.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            before = snapshot()
            for path in ('/dashboard', '/learning/path?level=intermediate', '/learning/exercises?level=advanced&limit=3', '/learning/weak', '/learning/recommended',
                         '/learning/reteach?conversation_id=' + conversation, '/experiments/templates', '/research/documents/tcp-handshake', '/research/summaries/1'):
                self.assertIn(self.get(path.replace('/api/phase3', '')).status_code, (200, 404), path)
            after = snapshot()
            # concept_mastery.ensure() (existing behaviour of its own GET routes) idempotently creates the empty concept_events table; no row changes anywhere.
            self.assertEqual({t: n for t, n in after.items() if t in before}, before)
            self.assertTrue(all(n == 0 for t, n in after.items() if t not in before), after)
        self.assertFalse(self.db_file.exists())

    def test_no_model_is_called_by_any_dashboard_route(self):
        self.ingest_all()
        self.post('/research/check-claims', {'claims': ['TCP opens a connection with a three-way handshake.']})
        self.post('/experiments/plan', {'template': 'lockout_limit', 'seed': 1})
        for path in ('/dashboard', '/learning/weak', '/learning/exercises', '/learning/path', '/learning/recommended'):
            self.get(path)
        self.assertIsNone(self.model.received)

    def test_local_boundary_applies_to_the_new_routes(self):
        for kwargs in ({'headers': {'host': 'evil.example.com'}}, {'headers': {'origin': 'http://evil.example'}}):
            self.assertEqual(self.get('/dashboard', **kwargs).status_code, 403, kwargs)
        self.assertEqual(self.post('/research/ingest', {'doc_id': 'tcp-handshake'}, headers={'origin': 'http://evil.example'}).status_code, 403)
        self.assertEqual(self.post('/experiments/plan', {'template': 'lockout_limit'}, headers={'origin': 'http://evil.example'}).status_code, 403)
        self.assertEqual(self.client.get('/api/phase3/dashboard', headers={'sec-fetch-site': 'bogus'}).status_code, 403)
        self.assertFalse(self.db_file.exists())

    def test_methods_are_restricted(self):
        for method, path in (('delete', '/dashboard'), ('put', '/research/ingest'), ('patch', '/experiments/plan'), ('get', '/research/ingest'), ('post', '/dashboard')):
            self.assertIn(getattr(self.client, method)('/api/phase3' + path).status_code, (404, 405), (method, path))


class ResearchRouteTests(DashboardCase):
    def test_ingest_view_and_topic_history(self):
        results = self.ingest_all()
        self.assertTrue(all(r.status_code == 201 for r in results))
        self.assertEqual([r.json()['status'] for r in results], ['ingested', 'ingested_near_duplicate', 'ingested', 'ingested', 'ingested', 'ingested', 'duplicate_exact'])
        board = self.get('/dashboard').json()['research']
        self.assertEqual(len(board['documents']), 6)
        self.assertEqual(board['labels'], {'documents': 'OBSERVED', 'topics': 'HEURISTIC', 'claim_checks': 'HEURISTIC'})
        self.assertTrue(any(t['topic'] == 'network_scanning' and t['documents'] == 2 for t in board['topics']))
        view = self.get('/research/documents/tcp-handshake').json()
        self.assertEqual((view['label'], view['topic_label']), ('OBSERVED', 'HEURISTIC'))
        self.assertTrue(all(c['line_start'] <= c['line_end'] for c in view['chunks']))
        self.assertTrue(self.db_file.exists())

    def test_ingest_refuses_paths_unknown_ids_and_bad_bodies(self):
        for ident in ('../../Windows/win.ini', '..\\x', 'C:\\Windows\\win.ini', '/etc/passwd', 'a/b.md', 'not-approved', "x'; DROP TABLE documents;--", '.hidden'):
            response = self.post('/research/ingest', {'doc_id': ident})
            self.assertEqual(response.status_code, 422, ident)
            self.assertIn(response.json()['detail']['code'], ('path_not_allowed', 'not_approved', 'bad_identifier'))
        for body in ({'doc_id': 123}, {'doc_id': ''}, {'doc_id': 'x' * 65}, {'doc_id': 'tcp-handshake', 'path': '/etc/passwd'}, {}, [], None, {'doc_id': ['a']}, {'doc_id': None}):
            self.assertEqual(self.post('/research/ingest', body).status_code, 422, body)
        self.assertEqual(self.get('/dashboard').json()['research']['documents'], [])

    def test_document_viewer_validates_ids(self):
        self.ingest_all()
        for ident in ('..%2F..%2Fetc%2Fpasswd', 'UPPER', 'a' * 80, '%00', 'nope', '..'):
            self.assertEqual(self.get('/research/documents/' + ident).status_code, 404, ident)
        self.assertEqual(self.get('/research/documents/tcp-handshake').status_code, 200)

    def test_claim_checks_are_recorded_and_retrievable(self):
        self.ingest_all()
        response = self.post('/research/check-claims', {'claims': ['TCP opens a connection with a three-way handshake.', 'SHA-256 produces a 512 bit digest.', 'Bananas are yellow fruit.']})
        self.assertEqual(response.status_code, 201)
        body = response.json()
        self.assertEqual((len(body['facts']), len(body['uncertain']), len(body['unsupported'])), (1, 1, 1))
        self.assertIs(body['verified'], False)
        self.assertIs(body['proof'], False)
        stored = self.get('/research/summaries/%d' % body['id'])
        self.assertEqual(stored.status_code, 200)
        self.assertEqual(stored.json()['summary_hash'], body['summary_hash'])
        self.assertEqual(self.get('/dashboard').json()['research']['recent_summaries'][0]['claim_count'], 3)

    def test_claim_limits_and_injection_text(self):
        self.ingest_all()
        for body in ({'claims': []}, {'claims': ['x'] * 21}, {'claims': ['y' * 301]}, {'claims': ['   ']}, {'claims': [5]}, {'claims': 'text'}, {'claims': ['a claim'], 'extra': 1}, {}):
            self.assertEqual(self.post('/research/check-claims', body).status_code, 422, str(body)[:40])
        payload = "TCP handshake'; DROP TABLE documents; --"
        self.assertEqual(self.post('/research/check-claims', {'claims': [payload, '<script>alert(1)</script> handshake']}).status_code, 201)
        self.assertEqual(len(self.get('/dashboard').json()['research']['documents']), 6)

    def test_summary_ids_are_validated(self):
        for ident in ('0', '-1', '9999', '99999999999999999999', 'abc', '1.5'):
            self.assertIn(self.get('/research/summaries/' + ident).status_code, (404, 422), ident)


class LearningRouteTests(DashboardCase):
    def test_paths_exercises_weak_and_recommended(self):
        for level in ('beginner', 'intermediate', 'advanced'):
            path = self.get('/learning/path?level=' + level).json()
            self.assertEqual((path['level'], len(path['tools'])), (level, 7))
            self.assertEqual(self.get('/learning/path?level=%s&tool_id=nmap' % level).json()['tools'][0]['tool_id'], 'nmap')
        for bad in ('/learning/path?level=expert', '/learning/path?tool_id=bogus', '/learning/exercises?limit=0', '/learning/exercises?limit=21', '/learning/exercises?level=x',
                    '/learning/exercises?tool_id=../x', '/learning/exercises?limit=abc'):
            self.assertEqual(self.get(bad).status_code, 422, bad)
        exercises = self.get('/learning/exercises?level=beginner&tool_id=nmap&limit=4').json()
        self.assertEqual(len(exercises['exercises']), 4)
        self.assertIn('does not prove mastery', exercises['caveat'])
        self.assertEqual(self.get('/learning/weak').json()['weak'], [])
        self.assertEqual(len(self.get('/learning/recommended?limit=2').json()['recommendations']), 2)

    def test_a_wrong_server_checked_answer_surfaces_as_a_weak_point_and_a_recommendation(self):
        session = self.client.post('/api/learning/workflow/sessions', json={'tool_id': 'nmap'}).json()
        session = session.get('session_id') or session['id']
        q = next(q for q in QUESTIONS['nmap'] if q['level'] == 'beginner')
        wrong = next(k for k in 'abc' if k != q['correct'])
        self.assertEqual(self.client.post('/api/learning/workflow/sessions/%s/quiz/answer' % session, json={'question_id': q['id'], 'choice': wrong}).status_code, 200)
        weak = self.get('/learning/weak').json()
        self.assertEqual(weak['weak'][0]['study_point'], q['study_point'])
        self.assertEqual(self.get('/learning/recommended').json()['recommendations'][0]['reason'], 'WEAK_STUDY_POINT')
        dash = self.get('/dashboard').json()['learning']
        self.assertEqual(dash['labels']['weak_points'], 'HEURISTIC')
        self.assertEqual(next(t for t in dash['tools'] if t['topic'] == 'tool:nmap')['state'], 'confused')

    def test_quiz_results_cannot_be_forged_through_the_dashboard_or_the_events_api(self):
        for body in ({'topic': 'tool:nmap', 'event': 'quiz_correct'},):
            self.assertEqual(self.client.post('/api/concepts/events', json=body).status_code, 403)
        for path in ('/learning/weak', '/learning/recommended', '/learning/exercises'):
            self.assertEqual(self.post(path, {'topic': 'tool:nmap', 'event': 'quiz_correct'}).status_code, 405)
        self.assertEqual(self.get('/dashboard').json()['learning']['weak']['answers_considered'], 0)

    def test_reteach_uses_the_servers_saved_messages_for_the_conversation(self):
        conversation = self.client.post('/api/conversations', json={'teaching_level': 'beginner'}).json()['id']
        for message in ('What is nmap?', 'give another example', 'what about -sV?', 'x.x'):
            self.client.post('/api/conversations/%s/messages' % conversation, json={'message': message})
        plan = self.get('/learning/reteach?conversation_id=' + conversation).json()
        self.assertEqual((plan['status'], plan['root_question'], plan['tool_id'], plan['level']), ('OK', 'What is nmap?', 'nmap', 'beginner'))
        forged = self.get('/learning/reteach', params={'conversation_id': conversation, 'messages': json.dumps(['What is YARA?'])}).json()
        self.assertEqual(forged['root_question'], 'What is nmap?')
        for bad in ('x' * 36, 'not-a-uuid', '00000000-0000-0000-0000-000000000000', "' OR 1=1 --" + 'x' * 25, '..'):
            self.assertEqual(self.get('/learning/reteach', params={'conversation_id': bad}).status_code, 404 if len(bad) == 36 else 422, bad)
        self.assertEqual(self.get('/learning/reteach').status_code, 422)


class ExperimentRouteTests(DashboardCase):
    def test_templates_and_plan(self):
        self.assertEqual(len(self.get('/experiments/templates').json()['templates']), 3)
        first = self.post('/experiments/plan', {'template': 'scan_alert_threshold', 'seed': 7})
        second = self.post('/experiments/plan', {'template': 'scan_alert_threshold', 'seed': 7})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.text, second.text)
        body = first.json()
        self.assertEqual((body['label'], body['plan']['label'], body['report']['results_label']), ('SIMULATED',) * 3)
        self.assertEqual(body['plan']['plan_hash'], 'c85eb1dc8765acb7632aba821b3b3e549b8c85fcc5fe5da3ae114e610eea89bc')
        self.assertIn('## Simulated results (SIMULATED, not observed)', body['markdown'])
        self.assertFalse(body['report']['observed_results']['available'])

    def test_real_targets_and_bad_parameters_are_refused(self):
        for target in ('8.8.8.8', '192.168.236.131', 'example.com', 'http://192.0.2.1', '127.0.0.1', '192.0.2.10; whoami'):
            self.assertEqual(self.post('/experiments/plan', {'template': 'lockout_limit', 'target': target}).status_code, 422, target)
        for body in ({'template': 'nope'}, {'template': 'lockout_limit', 'seed': '5'}, {'template': 'lockout_limit', 'seed': True}, {'template': 'lockout_limit', 'seed': -1},
                     {'template': 'lockout_limit', 'seed': 1.5}, {'template': 'lockout_limit', 'records': 10}, {'template': 'lockout_limit', 'values': [0]},
                     {'template': 'lockout_limit', 'values': [3] * 7}, {'template': 'lockout_limit', 'notes': 'x' * 201}, {'template': 'lockout_limit', 'command': 'nmap 8.8.8.8'},
                     {'template': 'lockout_limit', 'execute': True}, {}, None):
            self.assertEqual(self.post('/experiments/plan', body).status_code, 422, str(body)[:50])
        self.assertEqual(self.post('/experiments/plan', {'template': 'lockout_limit', 'target': '192.0.2.10', 'notes': 'see 8.8.8.8 `x`'}).status_code, 200)

    def test_experiments_never_touch_the_databases(self):
        self.post('/experiments/plan', {'template': 'marker_rule_specificity', 'seed': 3})
        self.assertFalse(self.db_file.exists())


class WiringTests(unittest.TestCase):
    def test_app_mounts_the_router_without_changing_existing_routes(self):
        source = (REPO / 'mycyberai' / 'api.py').read_text(encoding='utf-8')
        self.assertEqual(source.count('phase3_router'), 2, 'api.py should contain exactly the import and the include')
        self.assertIn("phase3_router(store, ROOT / 'research_samples', settings.database)", source)

    def test_panel_and_script_are_in_the_page(self):
        html = (REPO / 'static' / 'index.html').read_text(encoding='utf-8')
        self.assertIn('<details id="phase3-panel">', html)
        self.assertEqual(html.count('/static/phase3-dashboard.js'), 1)
        self.assertNotIn('onerror', html.split('phase3-panel', 1)[1].split('</details>', 1)[0])


if __name__ == '__main__':
    unittest.main()
"""Offline pipeline acceptance; all storage and HTTP responses are disposable."""
import json
import time
import unittest
from unittest.mock import patch
import httpx
import test_workspace as workspace_fixture
from mycyberai.intelligence.network import OfficialHTTP
from mycyberai.intelligence.feeds import Feeds


class ResearchAcceptance(unittest.IsolatedAsyncioTestCase):
    setUp = workspace_fixture.Fixture.setUp
    tearDown = workspace_fixture.Fixture.tearDown

    async def test_source_to_report_and_unapproved_demonstration(self):
        def response(request):
            return httpx.Response(200, json={'totalResults': 1, 'vulnerabilities': [
                {'cve': {'id': 'CVE-2026-1000', 'published': '2026-01-01',
                         'lastModified': '2026-01-02', 'descriptions': [
                             {'lang': 'en', 'value': 'OFFLINE FIXTURE: nmap teaching metadata; not a real vulnerability claim.'}]}}]})
        feeds = Feeds(self.intel.repository, self.intel.policy,
                      OfficialHTTP(self.intel.repository, self.intel.policy, httpx.MockTransport(response)))
        await feeds.sync('nvd')
        self.assertEqual(len(self.intel.repository.claims()), 1)
        await feeds.sync('nvd')
        self.assertEqual(len(self.intel.repository.claims()), 1)
        self.lab.register({'id': 'fixture', 'ip': '127.0.0.1', 'network': '127.0.0.1/32',
                           'declaration': 'Disposable offline fixture only; no execution.',
                           'allowed_kinds': ['tcp_ports'], 'allowed_ports': [8765],
                           'expires_at': time.time()+600})
        self.lab.authorize_target('fixture')  # Temporary registry, not gate acceptance.
        async def generate(messages, reserve):
            reserve()
            sources = json.loads(messages[1]['content'])['sources']
            value = workspace_fixture.reasoning({'target_id': 'fixture', 'kind': 'tcp_ports', 'ports': [8765], 'duration_seconds': 5})
            value['hypotheses'][0]['source_ids'] = [sources[0]['id']]
            return json.dumps(value)
        self.workspace.generate = generate
        from mycyberai.workspace import SessionRequest
        row = self.workspace.create(SessionRequest(topic='nmap', objective='Evaluate fixture evidence', iterations=1))
        with self.store.connect() as db:
            db.execute("UPDATE research_workspaces SET status='running' WHERE id=?", (row['id'],))
        with patch.object(self.lab.backend, 'execute', side_effect=AssertionError('No execution allowed')) as execute:
            await self.workspace.advance(row['id'])
            execute.assert_not_called()
        detail = self.workspace.detail(row['id'])
        self.assertIn('https://nvd.nist.gov/vuln/detail/CVE-2026-1000', detail['report'])
        self.assertIn('Source-derived claims (not independently verified)', detail['report'])
        self.assertTrue(detail['sources'][0]['snapshot_hash'])
        self.assertEqual(detail['rounds'][0]['hypotheses'][0]['classification'], 'Research hypothesis')
        run = self.lab.repo.run(detail['experiments'][0]['run_id'])
        self.assertEqual(run['status'], 'proposed')
        self.assertIsNone(run['approval_expires'])
        self.assertFalse(self.settings.lab_enabled)
        self.assertTrue(self.intel.digest.generate()['citations'])
        with self.assertRaises(ValueError):
            self.workspace.validate_round(json.dumps({'approve': True}), detail['sources'])
        self.intel.engine.kill(True)
        with self.assertRaises(PermissionError):
            self.intel.repository.enqueue('review')

"""Versioned approved-tag fixtures only; original method names retained for traceability. All model/HTTP responses are synthetic, not capability or inference verification."""
"""Behavioral stabilization contracts; no network/model/tool execution."""
import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch, AsyncMock
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.adaptive_engine import AdaptiveTeachingEngine
from test_final_teaching import RecordingModel

class StabilizationTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = str(Path(self.temp.name) / 'db.sqlite')
        self.model = RecordingModel()

    def app(self):
        return create_app(Settings(database=self.db, research_online=False, research_scheduler_enabled=False, kali_ssh_enabled=False, lab_enabled=False, live_teacher_enabled=False), self.model)

    def text(self, response):
        return ''.join((e.get('content', '') for line in response.text.splitlines() if line.startswith('{') for e in [json.loads(line)] if e.get('type') == 'token'))

    def test_mock_receipt_contract_preserves_pinned_request(self):
        import asyncio, httpx
        from mycyberai.ollama import Ollama
        client = Ollama(Settings())
        real = httpx.AsyncClient
        seen = []
        receipt = {}

        def respond(request):
            seen.append(json.loads(request.content)['model'])
            client.active_model = 'qwen2.5:7b'
            return httpx.Response(200, text=json.dumps({'message': {'content': 'MODEL DOUBLE'}, 'done': True}) + '\n')

        async def collect():
            with patch('mycyberai.ollama.httpx.AsyncClient', side_effect=lambda **kw: real(transport=httpx.MockTransport(respond), **kw)):
                return [x async for x in client.stream([{'role': 'user', 'content': 'fixture'}], model='qwen2.5:7b', receipt=receipt)]
        self.assertEqual(asyncio.run(collect()), ['MODEL DOUBLE'])
        self.assertEqual(seen, ['qwen2.5:7b'])
        self.assertEqual(receipt, dict(network_response=False, completed=True, finish_reason='stop'))

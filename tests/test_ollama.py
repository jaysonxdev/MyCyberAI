import asyncio
import unittest
from unittest.mock import patch
import httpx
from mycyberai.config import Settings
from mycyberai.ollama import Ollama

class OllamaProtocolTests(unittest.TestCase):
    def run_stream(self, body, receipt=None):
        real_client = httpx.AsyncClient
        def respond(request):
            self.assertEqual(request.url.path, '/api/chat')
            return httpx.Response(200, text=body)
        async def collect():
            with patch('mycyberai.ollama.httpx.AsyncClient', side_effect=lambda **kw: real_client(transport=httpx.MockTransport(respond), **kw)):
                return [token async for token in Ollama(Settings()).stream([{'role':'user','content':'test'}], receipt=receipt)]
        return asyncio.run(collect())
    def test_ndjson_tokens_and_done(self):
        self.assertEqual(self.run_stream('\n{"message":{"content":"hello"}}\n{"message":{"content":" world"},"done":true}\n'), ['hello',' world'])
    def test_truncated_upstream_is_error(self):
        with self.assertRaises(ValueError): self.run_stream('{"message":{"content":"partial"}}\n')
    def test_upstream_error_is_error(self):
        with self.assertRaises(ValueError): self.run_stream('{"error":"sensitive upstream error"}\n')
    def test_malformed_packet_is_error(self):
        with self.assertRaises(ValueError): self.run_stream('not json\n')

    def test_mock_transport_receipt_does_not_claim_network(self):
        receipt = {}
        self.run_stream('{"message":{"content":"ok"},"done":true}\n', receipt)
        self.assertEqual(receipt, {'network_response': False, 'completed': True, 'finish_reason': 'stop'})

    def test_adapter_configured_with_transport_double_labels_injected(self):
        from mycyberai.local_qwen_workflow_teacher import LocalQwenWorkflowTeacher
        real_client = httpx.AsyncClient
        # Build wire text structurally to keep escaping independent of literals.
        import json
        wire = json.dumps({'message': {'content': json.dumps({'text': 'Simulated'})}, 'done': True}) + '\n'
        with patch('mycyberai.ollama.httpx.AsyncClient', side_effect=lambda **kw: real_client(transport=httpx.MockTransport(lambda request: httpx.Response(200, text=wire)), **kw)):
            result = LocalQwenWorkflowTeacher(Settings()).answer(message='q', level='beginner', card={}, teaching={})
        self.assertEqual(result.provenance, 'injected')
        self.assertEqual(result.response, {'text': 'Simulated'})

    def test_receipts_remain_independent_with_interleaved_streams(self):
        import json
        real_client = httpx.AsyncClient
        def respond(request):
            label = json.loads(request.content)['messages'][-1]['content']
            return httpx.Response(200, text=json.dumps({'message': {'content': label}, 'done': True,
                                                       'done_reason': 'length' if label == 'a' else 'stop'}) + '\n')
        async def interleave():
            client = Ollama(Settings())
            one, two = {}, {}
            a = client.stream([{'role': 'user', 'content': 'a'}], receipt=one)
            b = client.stream([{'role': 'user', 'content': 'b'}], receipt=two)
            self.assertEqual(await a.__anext__(), 'a')
            self.assertEqual(await b.__anext__(), 'b')
            for stream in (b, a):
                with self.assertRaises(StopAsyncIteration):
                    await stream.__anext__()
            self.assertEqual(one['finish_reason'], 'length')
            self.assertEqual(two['finish_reason'], 'stop')
        with patch('mycyberai.ollama.httpx.AsyncClient', side_effect=lambda **kw: real_client(transport=httpx.MockTransport(respond), **kw)):
            asyncio.run(interleave())

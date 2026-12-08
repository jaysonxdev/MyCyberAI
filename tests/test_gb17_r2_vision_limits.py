"""Versioned approved-tag fixtures only; original method names retained for traceability. All model/HTTP responses are synthetic, not capability or inference verification."""
import asyncio
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.vision import normalize_image, decoder_available, MAX_BYTES, Vision

class VisionTests(unittest.TestCase):

    def test_provider_adapter_output_limits_and_failures(self):
        import httpx
        from unittest.mock import AsyncMock
        original = httpx.AsyncClient
        for packet, valid in (({'done': True, 'message': {'content': 'Uncertain terminal screenshot'}}, True), ({'done': False, 'message': {'content': 'partial'}}, False), ({'done': True, 'message': {'content': ''}}, False)):

            def handler(request):
                import json
                body = json.loads(request.content)
                self.assertEqual(body['model'], 'qwen2.5:7b')
                self.assertEqual(body['messages'][1]['images'], ['Zml4dHVyZQ=='])
                return httpx.Response(200, json=packet)
            vision = Vision(Settings(vision_model='qwen2.5:7b', vision_sequential=False))
            with patch.object(Vision, 'status', AsyncMock(return_value={'available': True})), patch('mycyberai.vision.httpx.AsyncClient', side_effect=lambda **kw: original(**kw, transport=httpx.MockTransport(handler))):
                if valid:
                    self.assertIn('Uncertain', asyncio.run(vision.describe([b'fixture'])))
                else:
                    with self.assertRaises(ValueError):
                        asyncio.run(vision.describe([b'fixture']))

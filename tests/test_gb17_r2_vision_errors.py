"""Versioned approved-tag fixtures only; original method names retained for traceability. All model/HTTP responses are synthetic, not capability or inference verification."""
import asyncio
import io
import os
import unittest
from unittest.mock import patch
import httpx
from mycyberai.config import Settings
from mycyberai.vision import Vision, VisionFailure, normalize_image, decoder_available

class VisionInference(unittest.TestCase):

    def run_fixture(self, handler):
        original = httpx.AsyncClient
        with patch('mycyberai.vision.httpx.AsyncClient', side_effect=lambda **kw: original(**kw, transport=httpx.MockTransport(handler))):
            return asyncio.run(Vision(Settings(vision_model='qwen2.5:7b')).describe([b'fixture']))

    def test_model_missing_no_text_unload_or_handoff(self):
        calls = []

        def handler(r):
            calls.append(r.url.path)
            return httpx.Response(404, json={'error': 'model absent SECRET'})
        with self.assertRaises(VisionFailure) as error:
            self.run_fixture(handler)
        self.assertEqual(error.exception.code, 'vision_model_missing')
        self.assertNotIn('SECRET', str(error.exception))
        self.assertEqual(calls, ['/api/show'])

    def test_oom_and_timeout_specific_sanitized_errors(self):
        for timeout in (False, True):

            def handler(r):
                if r.url.path == '/api/show':
                    return httpx.Response(200, json={'capabilities': ['vision']})
                if r.url.path == '/api/generate':
                    return httpx.Response(200, json={'done': True})
                if timeout:
                    raise httpx.ReadTimeout('SECRET', request=r)
                return httpx.Response(500, json={'error': 'CUDA out of memory SECRET'})
            with self.assertRaises(VisionFailure) as error:
                self.run_fixture(handler)
            self.assertEqual(error.exception.code, 'vision_timeout' if timeout else 'vision_memory')
            self.assertNotIn('SECRET', str(error.exception))

"""Unit tests for bounded, authenticated remote Ollama inference client."""

import io
import json
import socket
import unittest
import urllib.error
import urllib.request
from unittest.mock import MagicMock

from mycyberai.inference.client import (
    InferenceConnectionError,
    InferenceError,
    InferencePayloadError,
    InferenceTimeoutError,
    RemoteOllamaClient,
)
from mycyberai.inference.models import (
    APPROVED_MODEL_TAG,
    MAX_PROMPT_BYTES,
    MAX_RESPONSE_BYTES,
    InferenceRequest,
    InferenceResponse,
)


class MockHTTPResponse:
    def __init__(self, body_bytes: bytes, status: int = 200, headers: dict = None):
        self._body = io.BytesIO(body_bytes)
        self.status = status
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._body.read(n)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        pass


class TestRemoteOllamaClient(unittest.TestCase):
    def test_endpoint_validation(self):
        client = RemoteOllamaClient(endpoint="http://192.168.236.1:11434", auth_token="valid_token_123")
        self.assertEqual(client.endpoint, "http://192.168.236.1:11434")

        # Invalid schemes or malformed URLs should raise ValueError
        with self.assertRaises(ValueError):
            RemoteOllamaClient(endpoint="ftp://192.168.236.1:11434", auth_token="valid_token_123")
        with self.assertRaises(ValueError):
            RemoteOllamaClient(endpoint="not_a_url")

    def test_request_validation(self):
        # Empty prompt
        with self.assertRaises(ValueError):
            InferenceRequest(prompt="").validate()

        # Unapproved model tag
        with self.assertRaises(ValueError):
            InferenceRequest(prompt="test", model="unapproved_model:latest").validate()

        # Prompt too large (>64KB)
        huge_prompt = "A" * (MAX_PROMPT_BYTES + 100)
        with self.assertRaises(ValueError):
            InferenceRequest(prompt=huge_prompt).validate()

    def test_successful_generate(self):
        mock_opener = MagicMock()
        mock_body = json.dumps({
            "model": APPROVED_MODEL_TAG,
            "response": "Hello, cybersecurity analyst!",
            "done": True,
            "total_duration": 12345678,
            "prompt_eval_count": 15,
            "eval_count": 25,
        }).encode("utf-8")

        mock_opener.open.return_value = MockHTTPResponse(mock_body)

        client = RemoteOllamaClient(endpoint="http://127.0.0.1:11434", opener=mock_opener)
        req = InferenceRequest(prompt="Explain buffer overflows")
        resp = client.generate(req)

        self.assertIsInstance(resp, InferenceResponse)
        self.assertEqual(resp.text, "Hello, cybersecurity analyst!")
        self.assertEqual(resp.model, APPROVED_MODEL_TAG)
        self.assertTrue(resp.done)
        self.assertTrue(resp.is_safe_data_only)

        # Verify request parameters
        call_args = mock_opener.open.call_args
        self.assertIsNotNone(call_args)
        sent_req = call_args[0][0]
        self.assertEqual(sent_req.full_url, "http://127.0.0.1:11434/api/generate")
        payload = json.loads(sent_req.data.decode("utf-8"))
        self.assertEqual(payload["prompt"], "Explain buffer overflows")
        self.assertEqual(payload["model"], APPROVED_MODEL_TAG)

    def test_auth_token_header(self):
        mock_opener = MagicMock()
        mock_body = json.dumps({
            "model": APPROVED_MODEL_TAG,
            "response": "Authenticated response",
            "done": True,
        }).encode("utf-8")
        mock_opener.open.return_value = MockHTTPResponse(mock_body)

        client = RemoteOllamaClient(
            endpoint="http://192.168.236.1:11434",
            auth_token="secret_token_123",
            opener=mock_opener,
        )
        req = InferenceRequest(prompt="Verify auth")
        client.generate(req)

        sent_req = mock_opener.open.call_args[0][0]
        self.assertEqual(sent_req.headers.get("Authorization"), "Bearer secret_token_123")

    def test_model_substitution_detection(self):
        mock_opener = MagicMock()
        # Mock returns a substituted model tag
        mock_body = json.dumps({
            "model": "untrusted_compromised_model:32b",
            "response": "Malicious substituted payload",
            "done": True,
        }).encode("utf-8")
        mock_opener.open.return_value = MockHTTPResponse(mock_body)

        client = RemoteOllamaClient(endpoint="http://127.0.0.1:11434", opener=mock_opener)
        req = InferenceRequest(prompt="Test prompt")

        with self.assertRaises(InferenceError) as ctx:
            client.generate(req)
        self.assertIn("Model substitution detected", str(ctx.exception))

    def test_oversized_response_rejected(self):
        mock_opener = MagicMock()
        huge_response_body = b"x" * (MAX_RESPONSE_BYTES + 10)
        mock_opener.open.return_value = MockHTTPResponse(huge_response_body)

        client = RemoteOllamaClient(endpoint="http://127.0.0.1:11434", opener=mock_opener)
        req = InferenceRequest(prompt="Test large response")

        with self.assertRaises(InferencePayloadError):
            client.generate(req)

    def test_timeout_handling(self):
        mock_opener = MagicMock()
        mock_opener.open.side_effect = socket.timeout("timed out")

        client = RemoteOllamaClient(endpoint="http://127.0.0.1:11434", opener=mock_opener)
        req = InferenceRequest(prompt="Timeout test", timeout_seconds=1.0)

        with self.assertRaises(InferenceTimeoutError):
            client.generate(req)

    def test_connection_error_handling(self):
        mock_opener = MagicMock()
        mock_opener.open.side_effect = urllib.error.URLError("Connection refused")

        client = RemoteOllamaClient(endpoint="http://127.0.0.1:11434", opener=mock_opener)
        req = InferenceRequest(prompt="Connection error test")

        with self.assertRaises(InferenceConnectionError):
            client.generate(req)


if __name__ == "__main__":
    unittest.main()

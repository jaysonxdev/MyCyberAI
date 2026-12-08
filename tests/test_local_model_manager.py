import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock, AsyncMock
import httpx
from fastapi.testclient import TestClient

from mycyberai.config import Settings
from mycyberai.storage import Store
from mycyberai.ollama import Ollama
from mycyberai.model_manager import (
    LocalModelManager,
    TARGET_MODELS,
    DEFAULT_FALLBACK_MODEL,
    PREFERRED_TEACHING_MODEL,
    EXPERIMENTAL_COMMUNITY_MODEL,
    validate_identifier,
    is_experimental_model,
    get_model_tier,
    get_model_label,
    InvalidModelIdentifierError,
    ModelNotFoundError,
    ModelBusyError,
    OllamaUnavailableError,
)
from mycyberai.api import create_app


class MockFakeModel:
    def __init__(self, active_model=DEFAULT_FALLBACK_MODEL):
        self.active_model = active_model
        self.received = []
        self.last_model_used = None
        self.fail = False

    async def status(self, model_name=None):
        return True

    async def stream(self, messages, reserve=None, model=None, **kwargs):
        self.received = messages
        self.last_model_used = model or self.active_model
        yield 'Mock token 1 '
        if self.fail:
            raise httpx.ConnectError('Simulated upstream failure')
        yield 'Mock token 2'


class LocalModelManagerUnitTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / 'test.sqlite3')
        self.store = Store(self.db_path)
        self.store.initialize()
        self.settings = Settings(database=self.db_path, model=DEFAULT_FALLBACK_MODEL)
        self.model_client = MockFakeModel(active_model=DEFAULT_FALLBACK_MODEL)
        self.manager = LocalModelManager(self.store, self.settings, self.model_client)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_target_models_specification(self):
        self.assertIn(PREFERRED_TEACHING_MODEL, TARGET_MODELS)
        self.assertIn(EXPERIMENTAL_COMMUNITY_MODEL, TARGET_MODELS)
        self.assertIn(DEFAULT_FALLBACK_MODEL, TARGET_MODELS)

        preferred = TARGET_MODELS[PREFERRED_TEACHING_MODEL]
        self.assertEqual(preferred['tier'], 'preferred')
        self.assertFalse(preferred['is_experimental'])

        exp = TARGET_MODELS[EXPERIMENTAL_COMMUNITY_MODEL]
        self.assertEqual(exp['tier'], 'experimental')
        self.assertTrue(exp['is_experimental'])

        fallback = TARGET_MODELS[DEFAULT_FALLBACK_MODEL]
        self.assertEqual(fallback['tier'], 'fallback')
        self.assertFalse(fallback['is_experimental'])

    def test_experimental_model_detection(self):
        self.assertTrue(is_experimental_model('huihui_ai/qwen3-abliterated:8b'))
        self.assertTrue(is_experimental_model('some-user/model:abliterated'))
        self.assertTrue(is_experimental_model('uncensored-llama:7b'))
        self.assertTrue(is_experimental_model('my-experimental-model:latest'))
        self.assertFalse(is_experimental_model('qwen2.5:7b'))
        self.assertFalse(is_experimental_model('qwen3.5:9b'))
        self.assertFalse(is_experimental_model('llama3.1:8b'))

    def test_model_tier_and_label_helpers(self):
        self.assertEqual(get_model_tier(PREFERRED_TEACHING_MODEL), 'preferred')
        self.assertEqual(get_model_tier(EXPERIMENTAL_COMMUNITY_MODEL), 'experimental')
        self.assertEqual(get_model_tier(DEFAULT_FALLBACK_MODEL), 'fallback')
        self.assertEqual(get_model_tier('custom-model:latest'), 'standard')

        self.assertIn('Teaching', get_model_label(PREFERRED_TEACHING_MODEL))
        self.assertIn('Experimental', get_model_label(EXPERIMENTAL_COMMUNITY_MODEL))
        self.assertIn('Fallback', get_model_label(DEFAULT_FALLBACK_MODEL))
        self.assertEqual(get_model_label('unknown:latest'), 'unknown:latest')

    def test_identifier_validation(self):
        valid = [
            'qwen2.5:7b',
            'qwen3.5:9b',
            'huihui_ai/qwen3-abliterated:8b',
            'deepseek-r1:14b',
            'model.name-123_test:latest',
        ]
        for name in valid:
            self.assertEqual(validate_identifier(name), name)

        invalid = [
            '',
            '   ',
            'qwen 2.5:7b',
            'model;rm -rf /',
            '../etc/passwd',
            'model$name',
            'a' * 129,
            'model\x00tag',
        ]
        for bad in invalid:
            with self.assertRaises(InvalidModelIdentifierError):
                validate_identifier(bad)

    @patch('httpx.AsyncClient.get')
    def test_discovery_and_installed_models(self, mock_get):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            'models': [
                {
                    'name': 'qwen2.5:7b',
                    'size': 4700000000,
                    'details': {
                        'parameter_size': '7.6B',
                        'quantization_level': 'Q4_K_M',
                        'format': 'gguf',
                    }
                },
                {
                    'name': 'huihui_ai/qwen3-abliterated:8b',
                    'size': 5100000000,
                    'details': {
                        'parameter_size': '8.2B',
                        'quantization_level': 'Q4_K_M',
                        'format': 'gguf',
                    }
                }
            ]
        }
        mock_get.return_value = mock_response

        ollama_client = Ollama(self.settings)
        mgr = LocalModelManager(self.store, self.settings, ollama_client)

        tags = asyncio.run(mgr.list_installed_tags())
        self.assertIn('qwen2.5:7b', tags)
        self.assertIn('huihui_ai/qwen3-abliterated:8b', tags)
        self.assertNotIn('qwen3.5:9b', tags)

        overview = asyncio.run(mgr.get_overview())
        self.assertEqual(overview['active_model'], DEFAULT_FALLBACK_MODEL)
        self.assertFalse(overview['is_experimental'])
        self.assertEqual(len(overview['installed']), 2)

        candidates = {c['id']: c for c in overview['candidate_catalog']}
        self.assertTrue(candidates['qwen2.5:7b']['is_installed'])
        self.assertTrue(candidates['huihui_ai/qwen3-abliterated:8b']['is_installed'])
        self.assertFalse(candidates['qwen3.5:9b']['is_installed'])

    @patch('httpx.AsyncClient.get')
    def test_discovery_ollama_unreachable(self, mock_get):
        mock_get.side_effect = httpx.ConnectError('Connection refused')
        ollama_client = Ollama(self.settings)
        mgr = LocalModelManager(self.store, self.settings, ollama_client)

        with self.assertRaises(OllamaUnavailableError):
            asyncio.run(mgr.list_installed_tags())

    @patch('httpx.AsyncClient.get')
    def test_manual_model_selection_success(self, mock_get):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            'models': [
                {'name': 'qwen2.5:7b'},
                {'name': 'huihui_ai/qwen3-abliterated:8b'},
            ]
        }
        mock_get.return_value = mock_response

        ollama_client = Ollama(self.settings)
        mgr = LocalModelManager(self.store, self.settings, ollama_client)

        res = asyncio.run(mgr.select_model('huihui_ai/qwen3-abliterated:8b'))
        self.assertEqual(res['active_model'], 'huihui_ai/qwen3-abliterated:8b')
        self.assertTrue(res['is_experimental'])
        self.assertEqual(mgr.active_model, 'huihui_ai/qwen3-abliterated:8b')
        self.assertEqual(ollama_client.active_model, 'huihui_ai/qwen3-abliterated:8b')

        # Check persistence in store
        saved = self.store.setting('active_model')
        self.assertEqual(saved, 'huihui_ai/qwen3-abliterated:8b')

    @patch('httpx.AsyncClient.get')
    def test_manual_model_selection_missing_raises_guidance(self, mock_get):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            'models': [{'name': 'qwen2.5:7b'}]
        }
        mock_get.return_value = mock_response

        ollama_client = Ollama(self.settings)
        mgr = LocalModelManager(self.store, self.settings, ollama_client)

        with self.assertRaises(ModelNotFoundError) as ctx:
            asyncio.run(mgr.select_model('qwen3.5:9b'))

        err_msg = str(ctx.exception)
        self.assertIn('not installed in local Ollama', err_msg)
        self.assertIn('ollama run qwen3.5:9b', err_msg)
        # Active model should NOT have silently switched
        self.assertEqual(mgr.active_model, DEFAULT_FALLBACK_MODEL)

    def test_rollback_mechanism(self):
        # Set active model to experimental
        self.store.set_setting('active_model', EXPERIMENTAL_COMMUNITY_MODEL)
        mgr = LocalModelManager(self.store, self.settings, self.model_client)
        self.assertEqual(mgr.active_model, EXPERIMENTAL_COMMUNITY_MODEL)

        # Rollback
        res = asyncio.run(mgr.rollback_to_default())
        self.assertEqual(res['active_model'], DEFAULT_FALLBACK_MODEL)
        self.assertEqual(mgr.active_model, DEFAULT_FALLBACK_MODEL)
        self.assertEqual(self.store.setting('active_model'), DEFAULT_FALLBACK_MODEL)

    def test_persistence_across_manager_reinitialization(self):
        self.store.set_setting('active_model', 'custom-model:latest')
        new_mgr = LocalModelManager(self.store, self.settings, self.model_client)
        self.assertEqual(new_mgr.active_model, 'custom-model:latest')


class LocalModelManagerApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / 'api_test.sqlite3')
        self.store = Store(self.db_path)
        self.store.initialize()
        self.settings = Settings(database=self.db_path, model=DEFAULT_FALLBACK_MODEL)
        self.model_client = MockFakeModel(active_model=DEFAULT_FALLBACK_MODEL)
        self.app = create_app(self.settings, self.model_client)
        # Discovery is fixture data; never query a shared Ollama service.
        for method,result in [('list_installed_tags',[DEFAULT_FALLBACK_MODEL]),('list_installed_models',[{'name':DEFAULT_FALLBACK_MODEL}])]:
            mocked=patch.object(self.app.state.model_manager,method,AsyncMock(return_value=result))
            mocked.start();self.addCleanup(mocked.stop)
        # Discovery is fixture data; never query a shared Ollama service.
        for method,result in [('list_installed_tags',[DEFAULT_FALLBACK_MODEL]),('list_installed_models',[{'name':DEFAULT_FALLBACK_MODEL}])]:
            mocked=patch.object(self.app.state.model_manager,method,AsyncMock(return_value=result))
            mocked.start();self.addCleanup(mocked.stop)
        self.client = TestClient(self.app)
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp_dir.cleanup()

    def test_api_status_reports_model_and_experimental_flag(self):
        res = self.client.get('/api/status')
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data['model'], DEFAULT_FALLBACK_MODEL)
        self.assertFalse(data['is_experimental'])
        self.assertIn('Fallback', data['model_label'])

    def test_api_get_models_overview(self):
        res = self.client.get('/api/models')
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn('active_model', data)
        self.assertIn('installed', data)
        self.assertIn('candidate_catalog', data)
        self.assertEqual(data['active_model'], DEFAULT_FALLBACK_MODEL)
        self.assertEqual(len(data['candidate_catalog']), 3)

    def test_api_select_model_invalid_syntax(self):
        res = self.client.post('/api/models/select', json={'model': 'invalid$name/!@#'})
        self.assertEqual(res.status_code, 422)

    def test_api_select_model_uninstalled_returns_400_with_advice(self):
        res = self.client.post('/api/models/select', json={'model': 'qwen3.5:9b'})
        self.assertEqual(res.status_code, 400)
        detail = res.json()['detail']
        self.assertIn('not installed in local Ollama', detail)
        self.assertIn('ollama run qwen3.5:9b', detail)

    def test_api_rollback_endpoint(self):
        # Set active model in manager directly for testing rollback
        self.app.state.model_manager.active_model = EXPERIMENTAL_COMMUNITY_MODEL
        res = self.client.post('/api/models/rollback')
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data['active_model'], DEFAULT_FALLBACK_MODEL)
        self.assertEqual(self.app.state.model_manager.active_model, DEFAULT_FALLBACK_MODEL)

    def test_single_turn_model_isolation(self):
        # Start a conversation
        c_res = self.client.post('/api/conversations', json={'mode': 'teacher'})
        self.assertEqual(c_res.status_code, 201)
        cid = c_res.json()['id']

        # Ensure model manager active_model is DEFAULT_FALLBACK_MODEL
        self.app.state.model_manager.active_model = DEFAULT_FALLBACK_MODEL

        # Send a message and consume the streaming generator
        msg_res = self.client.post(f'/api/conversations/{cid}/messages', json={'message': 'Explain BGP route reflectors'})
        self.assertEqual(msg_res.status_code, 200)
        self.assertTrue(len(msg_res.text) > 0)

        # Verify that MockFakeModel recorded the turn used DEFAULT_FALLBACK_MODEL
        self.assertEqual(self.model_client.last_model_used, DEFAULT_FALLBACK_MODEL)

    def test_single_turn_pinned_model_across_mid_turn_switch(self):
        # Create conversation
        c_res = self.client.post('/api/conversations', json={'mode': 'teacher'})
        cid = c_res.json()['id']

        # Pin active model to fallback initially
        self.app.state.model_manager.active_model = DEFAULT_FALLBACK_MODEL

        # Captured model during turn
        stream_recorded_models = []
        original_stream = self.model_client.stream

        async def tracking_stream(messages, reserve=None, model=None, **kwargs):
            stream_recorded_models.append(model)
            # Simulate a concurrent model switch happening while turn is in-flight
            self.app.state.model_manager.active_model = EXPERIMENTAL_COMMUNITY_MODEL
            async for token in original_stream(messages, reserve=reserve, model=model, **kwargs):
                yield token

        self.model_client.stream = tracking_stream

        # Execute turn
        msg_res = self.client.post(f'/api/conversations/{cid}/messages', json={'message': 'Explain BGP route reflectors'})
        self.assertEqual(msg_res.status_code, 200)
        _ = msg_res.text

        # Verify that the turn in-flight stayed pinned to DEFAULT_FALLBACK_MODEL
        self.assertEqual(stream_recorded_models, [DEFAULT_FALLBACK_MODEL])
        # And the new active model took effect only for subsequent requests
        self.assertEqual(self.app.state.model_manager.active_model, EXPERIMENTAL_COMMUNITY_MODEL)


if __name__ == '__main__':
    unittest.main()

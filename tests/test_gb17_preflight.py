"""Independent no-network GB-17 reproduction; expectations unchanged across the repair."""
import asyncio, os, unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
import httpx
from mycyberai.config import Settings
from mycyberai.model_manager import LocalModelManager
from mycyberai.ollama import Ollama

BAD = 'qwen3.5:9b'
GOOD = 'qwen2.5:7b'
class MemoryStore:
    def __init__(self, saved=None): self.values = {} if saved is None else {'active_model': saved}
    def setting(self, key): return self.values.get(key)
    def set_setting(self, key, value): self.values[key] = value

class GB17Preflight(unittest.TestCase):
    def test_startup_rejects_prohibited_model(self):
        with self.assertRaises(ValueError): Settings(model=BAD)
    def test_environment_loading_rejects_prohibited_model(self):
        with patch.dict(os.environ, {'MYCYBERAI_MODEL': BAD}):
            with self.assertRaises(ValueError): Settings()
    def test_persisted_prohibited_selection_fails_closed_and_is_preserved(self):
        store=MemoryStore(BAD)
        with self.assertRaises(ValueError): LocalModelManager(store, Settings())
        self.assertEqual(store.setting('active_model'), BAD)
    def test_select_rejects_installed_prohibited_model_before_discovery(self):
        manager=LocalModelManager(MemoryStore(), Settings())
        with patch.object(manager,'list_installed_tags',new=AsyncMock(return_value=[BAD,GOOD])) as tags:
            with self.assertRaises(ValueError): asyncio.run(manager.select_model(BAD))
            tags.assert_not_awaited()
        self.assertEqual(manager.active_model,GOOD)
    def test_client_assignment_rejects_prohibited_model(self):
        client=Ollama(Settings())
        with self.assertRaises(ValueError): client.active_model=BAD
        self.assertEqual(client.active_model,GOOD)
    def test_inference_rejects_explicit_prohibited_model_before_http(self):
        client=Ollama(Settings()); requests=[]; real=httpx.AsyncClient
        def reply(request):
            requests.append(request)
            return httpx.Response(200,text='{"message":{"content":"SYNTHETIC"},"done":true}\n')
        async def run(): return [chunk async for chunk in client.stream([],model=BAD)]
        with patch('mycyberai.ollama.httpx.AsyncClient',side_effect=lambda **kw:real(transport=httpx.MockTransport(reply),**kw)):
            with self.assertRaises(ValueError): asyncio.run(run())
        self.assertEqual(requests,[])

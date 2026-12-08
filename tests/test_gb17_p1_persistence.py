"""GB-25/26 P1-only contracts: real disposable SQLite, synthetic HTTP, no inference."""
import asyncio,hashlib,json,sqlite3,tempfile,unittest
from contextlib import closing,contextmanager
from pathlib import Path
from unittest.mock import AsyncMock,patch
import httpx
from mycyberai.config import Settings
from mycyberai.model_manager import LocalModelManager
from mycyberai.model_policy import ModelPolicyError
from mycyberai.ollama import Ollama
from mycyberai.storage import Store

GOOD='qwen2.5:7b'
AUDITED_SHA256='60d9f902e41f0286f67079c9a3608022b4f173a10fd3334f13299e1bc38e5526'
class PersistenceContracts(unittest.TestCase):
 @contextmanager
 def fixture(self):
  with tempfile.TemporaryDirectory() as directory:
   path=Path(directory)/'settings.sqlite3';settings=Settings(database=str(path));store=Store(str(path));client=Ollama(settings);manager=LocalModelManager(store,settings,client)
   with store.connect() as db:db.execute('INSERT INTO settings(key,value) VALUES (?,?)',('unrelated',json.dumps('keep')))
   self.assertIsNone(self.saved(path));yield path,store,client,manager
 def saved(self,path):
  with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:row=db.execute("SELECT value FROM settings WHERE key='active_model'").fetchone()
  return None if row is None else row[0]
 def snapshot(self,path):
  with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:return db.execute('SELECT key,value FROM settings ORDER BY key').fetchall()
 def assert_saved(self,writer,path):
  writer.assert_called_once_with('active_model',GOOD)
  self.assertEqual(self.saved(path),GOOD,'A live setting alone is insufficient: a fresh SQLite connection must observe the write')
 def fail_inserts(self,store):
  with store.connect() as db:db.execute("CREATE TRIGGER synthetic_save_failure BEFORE INSERT ON settings WHEN NEW.key='active_model' BEGIN SELECT RAISE(ABORT,'synthetic disk failure'); END")
 def test_complete_audited_file_sha256(self):
  path=Path(__file__).resolve().parents[1]/'mycyberai/model_manager.py'
  self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),AUDITED_SHA256)
 def test_selection_writes_expected_setting_and_reloads(self):
  with self.fixture() as (path,store,client,manager):
   with patch.object(store,'set_setting',wraps=store.set_setting) as writer,patch.object(manager,'list_installed_tags',new=AsyncMock(return_value=[GOOD])):
    result=asyncio.run(manager.select_model(GOOD));self.assertEqual(result['status'],'selected');self.assert_saved(writer,path)
   self.assertEqual(manager.active_model,GOOD);self.assertEqual(client.active_model,GOOD);self.assertEqual(LocalModelManager(Store(str(path)),Settings()).active_model,GOOD)
 def test_failed_selection_save_preserves_memory_and_persistent_rows(self):
  with self.fixture() as (path,store,client,manager):
   self.fail_inserts(store);before=self.snapshot(path)
   with patch.object(store,'set_setting',wraps=store.set_setting) as writer,patch.object(manager,'list_installed_tags',new=AsyncMock(return_value=[GOOD])):
    with self.assertRaises(sqlite3.IntegrityError):asyncio.run(manager.select_model(GOOD))
    writer.assert_called_once_with('active_model',GOOD)
   self.assertEqual(self.snapshot(path),before);self.assertIsNone(self.saved(path));self.assertEqual(manager.active_model,GOOD);self.assertEqual(client.active_model,GOOD)
 def test_pinned_request_has_verified_selection_write(self):
  with self.fixture() as (path,store,client,manager):
   with patch.object(store,'set_setting',wraps=store.set_setting) as writer,patch.object(manager,'list_installed_tags',new=AsyncMock(return_value=[GOOD])):
    asyncio.run(manager.select_model(GOOD));self.assert_saved(writer,path);pinned=manager.active_model
    real=httpx.AsyncClient;requests=[]
    class Chunks(httpx.AsyncByteStream):
     async def __aiter__(self):
      yield b'{"message":{"content":"first"}}\n'
      yield b'{"message":{"content":"second"},"done":true}\n'
    def reply(request):requests.append(json.loads(request.content));return httpx.Response(200,stream=Chunks())
    async def run():
     stream=client.stream([],model=pinned);self.assertEqual(await anext(stream),'first');client._active_model='qwen3.5:9b'
     self.assertEqual([s async for s in stream],['second'])
     with self.assertRaises(ModelPolicyError):[s async for s in client.stream([])]
    with patch('mycyberai.ollama.httpx.AsyncClient',side_effect=lambda **kw:real(transport=httpx.MockTransport(reply),**kw)):asyncio.run(run())
    self.assertEqual([r['model'] for r in requests],[GOOD]);self.assert_saved(writer,path)
   self.assertEqual(manager.active_model,GOOD);self.assertEqual(self.saved(path),GOOD)
 def test_rollback_performs_required_write_and_reloads(self):
  with self.fixture() as (path,store,client,manager):
   with patch.object(store,'set_setting',wraps=store.set_setting) as writer:
    result=asyncio.run(manager.rollback_to_default());self.assertEqual(result['status'],'rolled_back');self.assertEqual(result['active_model'],GOOD);self.assert_saved(writer,path)
   self.assertEqual(client.active_model,GOOD);self.assertEqual(LocalModelManager(Store(str(path)),Settings()).active_model,GOOD)
 def test_failed_rollback_save_preserves_memory_and_persistent_rows(self):
  with self.fixture() as (path,store,client,manager):
   self.fail_inserts(store);before=self.snapshot(path)
   with patch.object(store,'set_setting',wraps=store.set_setting) as writer:
    with self.assertRaises(sqlite3.IntegrityError):asyncio.run(manager.rollback_to_default())
    writer.assert_called_once_with('active_model',GOOD)
   self.assertEqual(self.snapshot(path),before);self.assertIsNone(self.saved(path));self.assertEqual(manager.active_model,GOOD);self.assertEqual(client.active_model,GOOD)

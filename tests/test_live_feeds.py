"""Opt-in official JSON feed verification. No scans, downloads of code, or user-data writes."""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from mycyberai.storage import Store
from mycyberai.intelligence.repository import IntelligenceStore
from mycyberai.intelligence.policy import Policy
from mycyberai.intelligence.network import OfficialHTTP
from mycyberai.intelligence.feeds import Feeds

@unittest.skipUnless(os.getenv('MYCYBERAI_FEED_TEST')=='1','Set MYCYBERAI_FEED_TEST=1 to read official internet metadata')
class LiveFeedTests(unittest.TestCase):
    def test_live_official_metadata(self):
        with tempfile.TemporaryDirectory() as folder:
            store=Store(str(Path(folder)/'feeds.sqlite3'));store.initialize()
            repo=IntelligenceStore(store);repo.initialize();policy=Policy(repo)
            feeds=Feeds(repo,policy,OfficialHTTP(repo,policy))
            async def collect():
                errors=[]
                for source in ('nvd','cisa_kev','cve'):
                    try:
                        result=await feeds.sync(source);print('\nLIVE FEED:',result)
                    except Exception as exc:
                        print('\nLIVE FEED:',source,type(exc).__name__)
                        errors.append(source+': '+type(exc).__name__)
                return errors
            errors=asyncio.run(collect())
            self.assertFalse(errors,'; '.join(errors))
            for source in ('nvd','cisa_kev','cve'):
                self.assertEqual(repo.feed(source)['status'],'ok')
                self.assertTrue(repo.feed(source)['last_success'])
    def test_live_update_metadata(self):
        from mycyberai.config import Settings
        from mycyberai.intelligence.updates import UpdateChecker
        with tempfile.TemporaryDirectory() as folder:
            store=Store(str(Path(folder)/'updates.sqlite3'));store.initialize()
            repo=IntelligenceStore(store);repo.initialize();policy=Policy(repo)
            checker=UpdateChecker(repo,policy,OfficialHTTP(repo,policy),Settings(database=store.path))
            print('\nLIVE UPDATES:',asyncio.run(checker.check()))
            reports=repo.updates()
            checked=[r for r in reports if r['component'] in {'ollama','fastapi','uvicorn','httpx'}]
            self.assertTrue(all(r['status']=='checked' for r in checked),checked)
            for item in checked:
                print('LIVE VERSION:',item['component'],item['installed'],'->',item['available'])
            self.assertEqual(next(r for r in reports if r['component']=='model')['status'],'not_checked')

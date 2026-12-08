"""Opt-in official documentation check; never connects to a VM."""
import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from mycyberai.api import create_app
from mycyberai.config import Settings

@unittest.skipUnless(os.getenv('MYCYBERAI_KALI_DOC_TEST')=='1','Set MYCYBERAI_KALI_DOC_TEST=1 for official Kali web documentation reads')
class LiveKaliDocsTests(unittest.TestCase):
    def test_official_index_and_nmap_documentation(self):
        with tempfile.TemporaryDirectory() as folder:
            app=create_app(Settings(database=str(Path(folder)/'docs.sqlite3'),kali_ssh_enabled=False,research_online=False))
            app.state.store.initialize();app.state.intelligence.repository.initialize();app.state.knowledge.repository.initialize()
            async def read():
                index=await app.state.knowledge.docs.fetch('all-tools')
                doc=await app.state.knowledge.docs.fetch('nmap')
                print('\nLIVE KALI DOCS:',index['entries'],'official tool index entries;',doc['source_version'])
                self.assertGreater(index['entries'],7)
                entry=app.state.knowledge.repository.entry('nmap')
                self.assertTrue(entry['sources']);self.assertEqual(entry['sources'][0]['source'],'official_kali')
                self.assertFalse(app.state.knowledge.ssh.connected)
                sources=app.state.knowledge.retrieval('teacher','Explain nmap',[])
                self.assertTrue(sources)
            asyncio.run(read())
            if os.getenv('MYCYBERAI_REAL_TEST')=='1':
                from fastapi.testclient import TestClient
                with TestClient(app) as client:
                    ident=client.post('/api/conversations',json={'mode':'teacher'}).json()['id']
                    for message in ('Explain nmap using the retrieved documentation. Do not propose a real scan.','x.x'):
                        response=client.post(f'/api/conversations/{ident}/messages',json={'message':message})
                        self.assertEqual(response.status_code,200)
                        self.assertIn('Retrieved references',response.text)
                        self.assertIn('https://www.kali.org/tools/nmap/',response.text)
                        self.assertIn('"type": "done"',response.text)
                    saved=client.get('/api/conversations/'+ident).json()['messages']
                    self.assertEqual(saved[-2]['content'],'x.x')
                    self.assertFalse(app.state.knowledge.ssh.connected)
                    print('LIVE TEACHER RAG: real Qwen explanations and x.x simplification included persisted official documentation citations; SSH stayed disabled.')

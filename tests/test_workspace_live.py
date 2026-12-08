"""Optional official-source + real local model check; no SSH or experiment dispatch."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from mycyberai.config import Settings
from mycyberai.storage import Store
from mycyberai.intelligence.service import Intelligence
from mycyberai.knowledge.service import Knowledge
from mycyberai.laboratory.service import Laboratory
from mycyberai.ollama import Ollama
from mycyberai.workspace import ResearchWorkspace,SessionRequest,Round


@unittest.skipUnless(os.getenv('MYCYBERAI_WORKSPACE_REAL_TEST')=='1',
                     'Set MYCYBERAI_WORKSPACE_REAL_TEST=1 for official CISA + local Qwen research; no Kali execution')
class LiveWorkspace(unittest.IsolatedAsyncioTestCase):
    async def test_live_source_attributed_research(self):
        with tempfile.TemporaryDirectory() as folder:
            settings=Settings(database=str(Path(folder)/'research.db'),research_online=True,
                              kali_ssh_enabled=False,lab_enabled=False)
            store=Store(settings.database);store.initialize()
            intelligence=Intelligence(store,settings);intelligence.repository.initialize()
            knowledge=Knowledge(store,intelligence,settings);knowledge.repository.initialize()
            lab=Laboratory(store,intelligence,settings);lab.repo.initialize()
            model=Ollama(settings)
            async def generate(messages,reserve):
                reserve();text=''
                async for chunk in model.stream(messages,schema=Round.model_json_schema()):
                    text+=chunk
                    if len(text)>16000:raise ValueError('Output bound')
                return text
            workspace=ResearchWorkspace(store,intelligence,knowledge,lab,generate);workspace.initialize()
            await intelligence.feeds.sync('cisa_kev')
            claims=intelligence.repository.claims();self.assertTrue(claims)
            topic=next(c['cve'] for c in claims if c['source']=='cisa_kev')
            row=workspace.create(SessionRequest(topic=topic,iterations=1,token_budget=2048,
                objective='Compare only supplied source claims, mark unavailable affected version/prerequisite details unknown. Generate one falsifiable hypothesis with source_ids. No authorized target exists, so experiment must be null. Do not invent references or claim a discovery.'))
            with store.connect() as db:db.execute("UPDATE research_workspaces SET status='running' WHERE id=?",(row['id'],))
            await workspace.advance(row['id'])
            report=workspace.detail(row['id'])
            self.assertEqual(report['status'],'completed');self.assertTrue(report['sources'])
            source_ids={s['id'] for s in report['sources']}
            cited={s for r in report['rounds'] for item in r['hypotheses']+r['comparisons'] for s in item['source_ids']}
            self.assertTrue(cited);self.assertLessEqual(cited,source_ids)
            self.assertEqual(report['experiments'],[]);self.assertEqual(lab.repo.runs(),[])
            self.assertIn('No novelty',report['report'])
            # Deliberately omit actual generated prose: integration is not a factual accuracy eval.
            print('\nLIVE WORKSPACE:',json.dumps({'status':report['status'],'source_count':len(report['sources']),
                'validated_citation_ids':sorted(cited),'generation_tokens_reserved':report['tokens_reserved'],
                'classification':'Research hypothesis','kali_experiments':0}))

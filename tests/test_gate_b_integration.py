"""Candidate integration acceptance: source-bound hand merges and inert boundaries."""
import asyncio,ast,hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from html.parser import HTMLParser
from tools import gate_b_port as port
from mycyberai.telegram.bot import TelegramBot
from mycyberai.telegram.config import TelegramConfig
from mycyberai.telegram.fake_transport import FakeTelegramTransport
from mycyberai.telegram.queue import TelegramOutboundQueue,P2_ALERT
from test_phase15_repair import private_fixture

class CandidateIntegration(unittest.TestCase):
 def manifest(self):return json.loads((port.ROOT/'docs/phase17-port/MANIFEST.json').read_text(encoding='utf-8'))
 def test_b1_api_is_exact_master_plus_hook_only(self):
  e=next(e for e in self.manifest()['files'] if e['path']=='mycyberai/api.py');before=port.source(port.MASTER,e['path']);expected=port.hand_merge(e,port.source(e['source_commit'],e['path']),before)
  self.assertEqual((port.ROOT/e['path']).read_bytes(),expected);self.assertEqual(expected.count(b'attach_phase17_components(app)'),1)
  compile(expected.decode('utf-8'),e['path'],'exec')
  for name in ['attach_academy_to_app','attach_investigation_to_app','attach_supervised_to_app','attach_android_to_app','attach_research_to_app','attach_training_to_app','attach_mobile_companion_to_app','attach_release_engineering_to_app','attach_tools_hub_to_app']:
   self.assertEqual(expected.count(name.encode()),before.count(name.encode()))
 def test_b2_navigation_preserves_master_script_and_event_attributes(self):
  class Inventory(HTMLParser):
   def __init__(self,text):super().__init__();self.scripts=[];self.handlers=[];self.agents=[];self.feed(text)
   def handle_starttag(self,tag,attrs):
    d=dict(attrs)
    if tag=='script':self.scripts.append(attrs)
    self.handlers.extend((tag,k,v) for k,v in attrs if k.lower().startswith('on'))
    if tag=='a' and d.get('href')=='/static/agents.html':self.agents.append(d)
  for e in self.manifest()['files']:
   if e['path'] not in port.NAV:continue
   raw=(port.ROOT/e['path']).read_bytes();before=port.source(port.MASTER,e['path']);expected=port.hand_merge(e,port.source(e['source_commit'],e['path']),before)
   self.assertEqual(raw,expected);old=Inventory(before.decode('utf-8'));new=Inventory(raw.decode('utf-8'));self.assertEqual(new.scripts,old.scripts);self.assertEqual(new.handlers,old.handlers);self.assertEqual(len(new.agents),1)
 def test_b9_all_source_and_evidence_outputs_match_receipt(self):
  receipt=json.loads((port.ROOT/'docs/gate-b-integration/PORT_RECEIPT.json').read_text(encoding='utf-8'));entries=receipt['all_entries'];self.assertEqual(len(entries),167)
  for e in entries:self.assertEqual(port.sha((port.ROOT/e['path']).read_bytes()),e['final_sha256'],e['path'])
  self.assertEqual(sum(e['action']=='DOCS_EVIDENCE_ONLY' for e in entries),96)
  generated=port.ROOT/'docs/phase17-security-foundation/candidate-api.py';self.assertEqual(generated.read_bytes(),port.source('ad10bf88','mycyberai/api.py'));self.assertNotEqual(generated.read_bytes(),(port.ROOT/'mycyberai/api.py').read_bytes())
 def test_b7_exact_type2_and_verbatim_init(self):
  for e in self.manifest()['files']:
   if e['path']==port.INIT:self.assertEqual(port.sha((port.ROOT/e['path']).read_bytes()),e['source_sha256'])
   if 'post_merge_sha256' in e:self.assertEqual(port.sha((port.ROOT/e['path']).read_bytes()),e['post_merge_sha256'])
  # Existing master model catalog and mock UI content are preserved except approved navigation.
  self.assertEqual((port.ROOT/'mycyberai/model_manager.py').read_bytes(),port.source(port.MASTER,'mycyberai/model_manager.py'))
 def test_agr4_ported_packages_and_agents_assets_have_no_forbidden_patterns(self):
  import fnmatch,re
  rules=json.loads((port.ROOT/'docs/phase17-port/FORBIDDEN_IMPORTS.json').read_text(encoding='utf-8'))['forbidden_rules']
  files=[f for name in ['unified_agents','telegram','continuous_learning'] for f in (port.ROOT/'mycyberai'/name).glob('*.py')]+[port.ROOT/'static/agents.js',port.ROOT/'static/agents.html']
  for f in files:
   text=f.read_text(encoding='utf-8')
   for rule in rules['grep_verifiable_forbidden_imports']+rules['grep_verifiable_forbidden_code_patterns']:self.assertIsNone(re.search(rule['pattern'],text),str(f)+' '+rule['pattern'])
   for tag in rules['prohibited_model_tags']:
    if '*' not in tag:self.assertNotIn(tag,text,str(f))
 def test_24_legacy_retirements_have_existing_replacement_methods(self):
  data=json.loads((port.ROOT/'docs/phase17-gate-b-remediation/telegram-disposition-20261116/LEGACY_DISPOSITION.json').read_text(encoding='utf-8'));self.assertEqual(len(data['cases']),24)
  for case in data['cases']:
   self.assertTrue(case['passing_replacements'])
   for replacement in case['passing_replacements']:
    module,cls,method=replacement['id'].split('.');tree=ast.parse((port.ROOT/'tests'/(module+'.py')).read_text(encoding='utf-8'))
    self.assertTrue(any(isinstance(c,ast.ClassDef) and c.name==cls and any(isinstance(m,ast.FunctionDef) and m.name==method for m in c.body) for c in tree.body),replacement['id'])
 def test_gb9_unprovisioned_replay_store_never_drains_an_existing_queue(self):
  with tempfile.TemporaryDirectory() as temp:
   root=private_fixture(temp);path=root/'missing-replay.sqlite3';queue=TelegramOutboundQueue(str(root/'outbound.sqlite3'));queue.enqueue(P2_ALERT,222,'Synthetic unverified fixture')
   config=TelegramConfig.offline_test_config(user_id=111,chat_id=222,database_path=str(path));transport=FakeTelegramTransport()
   with patch.object(transport,'send_message',wraps=transport.send_message) as send:
    for _ in range(2):
     bot=TelegramBot(config,transport,queue=queue);self.assertFalse(bot.auth_guard.ready);self.assertEqual(asyncio.run(bot.drain_outbound()),0)
    send.assert_not_awaited()
   self.assertEqual(transport.sent_messages,[]);self.assertEqual(queue.pending_count(),1);self.assertFalse(path.exists())

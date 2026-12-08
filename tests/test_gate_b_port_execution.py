"""Port-executor safety tests; no application, service or real authority required."""
import copy,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from tools import gate_b_port as port

class PortExecution(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name);self.data=b'synthetic fixture\n'
 def entry(self,action='COPY',path='tests/synthetic.txt'):
  return {'action':action,'path':path,'source_commit':'1234567','source_sha256':port.sha(self.data)}
 def plan(self,e,baseline=None):return port.plan(self.root,e,lambda pin,path:self.data,baseline)
 def test_all_eight_actions_are_explicit(self):
  self.assertEqual(port.ACTIONS,{'COPY','REPLACE','HAND_MERGE','COPY_AS_IS','DOCS_EVIDENCE_ONLY','GENERATE_EVIDENCE','HISTORICAL','EXCLUDE'})
  for action in ['COPY','COPY_AS_IS','HISTORICAL','DOCS_EVIDENCE_ONLY','GENERATE_EVIDENCE','EXCLUDE']:
   e=self.entry(action,'docs/synthetic.txt' if 'EVIDENCE' in action else 'tests/synthetic.txt')
   if action=='GENERATE_EVIDENCE':e['source_path']='mycyberai/api.py'
   result=self.plan([e]);self.assertEqual(len(result),0 if action=='EXCLUDE' else 1)
  e=self.entry('HAND_MERGE',port.INIT);self.assertEqual(self.plan([e])[0][1],self.data)
 def test_unknown_action_aborts_before_any_write(self):
  with self.assertRaises(port.PortError):self.plan([self.entry(),self.entry('NEW_ACTION','tests/other.txt')])
  self.assertEqual(list(self.root.iterdir()),[])
 def test_bad_hash_aborts_before_any_write(self):
  e=self.entry();e['source_sha256']='0'*64
  with self.assertRaises(port.PortError):self.plan([e])
  self.assertEqual(list(self.root.iterdir()),[])
 def test_unsafe_paths_and_case_collisions_fail(self):
  for path in ['../escape','/absolute','C:/escape','docs/x:stream','docs/../escape','docs/CON.txt','docs/x.','docs/.git/config','docs\\escape']:
   with self.assertRaises(port.PortError):self.plan([self.entry(path=path)])
  with self.assertRaises(port.PortError):self.plan([self.entry(path='tests/A.txt'),self.entry(path='tests/a.txt')])
 def test_generated_evidence_cannot_target_runtime(self):
  e=self.entry('GENERATE_EVIDENCE','mycyberai/api.py');e['source_path']='mycyberai/api.py'
  with self.assertRaises(port.PortError):self.plan([e])
 def test_unexpected_overwrite_is_rejected(self):
  path=self.root/'tests/synthetic.txt';path.parent.mkdir();path.write_bytes(b'existing')
  with self.assertRaises(port.PortError):self.plan([self.entry()])
  self.assertEqual(path.read_bytes(),b'existing')
 def test_replace_requires_exact_baseline_and_detects_stale_write(self):
  path=self.root/'tests/synthetic.txt';path.parent.mkdir();path.write_bytes(b'master')
  result=self.plan([self.entry('REPLACE')],lambda path:b'master');path.write_bytes(b'other owner')
  with patch.object(port,'ROOT',self.root),self.assertRaises(port.PortError):port.execute(result)
  self.assertEqual(path.read_bytes(),b'other owner')
 def test_reparse_or_symlink_destination_is_rejected(self):
  with patch.object(Path,'is_symlink',return_value=True),self.assertRaises(port.PortError):port.destination(self.root,'tests/file')
 def test_type2_source_count_endings_hash_and_model_scan(self):
  manifest=json.loads((port.ROOT/'docs/phase17-port/MANIFEST.json').read_text(encoding='utf-8'))
  for e in manifest['files']:
   if 'substitution' not in e:continue
   raw=port.source(e['source_commit'],e['path']);result=port.typed_substitution(e,raw)
   self.assertEqual(port.sha(result),e['post_merge_sha256']);self.assertNotIn(b'qwen3.5:9b',result)
   with self.assertRaises(port.PortError):port.typed_substitution(e,raw+b'corruption')
   duplicate=raw+e['substitution']['target'].encode();bad=copy.deepcopy(e);bad['source_sha256']=port.sha(duplicate)
   with self.assertRaises(port.PortError):port.typed_substitution(bad,duplicate)
   bad=copy.deepcopy(e);bad['line_endings']='CRLF' if e['line_endings']=='LF' else 'LF'
   with self.assertRaises(port.PortError):port.typed_substitution(bad,raw)
   bad=copy.deepcopy(e);bad['post_merge_sha256']='0'*64
   with self.assertRaises(port.PortError):port.typed_substitution(bad,raw)
 def test_api_hook_and_navigation_preserve_every_master_byte(self):
  manifest=json.loads((port.ROOT/'docs/phase17-port/MANIFEST.json').read_text(encoding='utf-8'))
  for e in manifest['files']:
   if e['action']!='HAND_MERGE' or e['path'] not in port.NAV|{'mycyberai/api.py'}:continue
   before=port.source(port.MASTER,e['path']);raw=port.source(e['source_commit'],e['path']);result=port.hand_merge(e,raw,before)
   self.assertIn(b'/static/agents.html' if e['path'] in port.NAV else b'attach_phase17_components(app)',result)
   self.assertGreater(len(result),len(before))

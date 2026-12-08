"""P3 cleanup regression checks; all execution occurs in an external archive."""
import ast,hashlib,importlib.util,json,sqlite3,subprocess,sys,tempfile,unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
GIT=['git','-c','safe.directory=*','--no-optional-locks']
AUDITED='60d9f902e41f0286f67079c9a3608022b4f173a10fd3334f13299e1bc38e5526'
MODEL='mycyberai/model_manager.py'
def git(*args,input=None):return subprocess.check_output(GIT+list(args),input=input,cwd=ROOT,stderr=subprocess.PIPE)
def module(path,name):
 spec=importlib.util.spec_from_file_location(name,ROOT/path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
class CleanupContracts(unittest.TestCase):
 def test_audited_bytes_remain_exact_lf(self):
  raw=(ROOT/MODEL).read_bytes();self.assertNotIn(b'\r',raw);self.assertEqual(hashlib.sha256(raw).hexdigest(),AUDITED)
 def test_scoped_attributes_enforce_text_lf(self):
  result=git('check-attr','text','eol','--',MODEL).decode()
  self.assertIn(MODEL+': text: set',result);self.assertIn(MODEL+': eol: lf',result)
  self.assertEqual((ROOT/'.gitattributes').read_text().strip(),'/mycyberai/model_manager.py text eol=lf')
 def test_checkout_with_autocrlf_true_preserves_audited_sha(self):
  with tempfile.TemporaryDirectory() as d:
   prefix=str(Path(d)/'checkout')+'/'
   git('-c','core.autocrlf=true','checkout-index','--prefix='+prefix,'--',MODEL)
   raw=(Path(prefix)/MODEL).read_bytes();self.assertNotIn(b'\r',raw);self.assertEqual(hashlib.sha256(raw).hexdigest(),AUDITED)
 def test_crlf_checkin_normalizes_to_exact_approved_git_blob(self):
  raw=(ROOT/MODEL).read_bytes();expected=git('rev-parse','HEAD:'+MODEL).strip()
  self.assertEqual(git('hash-object','--path='+MODEL,'--stdin',input=raw.replace(b'\n',b'\r\n')).strip(),expected)
  self.assertEqual(hashlib.sha256((ROOT/MODEL).read_bytes()).hexdigest(),AUDITED)
 def test_receipt_guard_rejects_all_project_roots_before_writing(self):
  backend=module('docs/gb17-r1/run_checks.py','p3_backend')
  with tempfile.TemporaryDirectory() as d:
   external=Path(d)/'receipt.json';other=Path(d)/'other-project'
   with self.assertRaises(ValueError):backend.require_external(ROOT/'receipt.json',[])
   with self.assertRaises(ValueError):backend.require_external(other/'receipt.json',[other])
   self.assertEqual(backend.require_external(external,[]),external.resolve());self.assertFalse(external.exists())
 def test_gb17_legacy_entrypoint_delegates_to_external_backend(self):
  legacy=module('docs/gb17/run_checks.py','p3_legacy_gb17')
  with patch.object(sys,'argv',['legacy','gb17','--output','external.json']),patch.object(legacy.runpy,'run_path') as run:
   legacy.main();self.assertEqual(sys.argv,[str(ROOT/'docs/gb17-r1/run_checks.py'),'gb17','--output','external.json']);run.assert_called_once_with(str(ROOT/'docs/gb17-r1/run_checks.py'),run_name='__main__')
 def test_gate_b_legacy_baseline_and_frozen_collection_are_explicit(self):
  legacy=module('docs/gate-b-integration/run_acceptance.py','p3_legacy_gate_b')
  with patch.object(sys,'argv',['legacy','historical490','--frozen','--baseline','--output','external.json']),patch('runpy.run_path') as run:
   legacy.main();self.assertEqual(sys.argv[2:4],['--ref','bf594c7d8fdcad85dcb429c4d46f16c764dd1084']);run.assert_called_once()
  with patch.object(sys,'argv',['legacy','gb17','--frozen','--output','external.json']),self.assertRaises(ValueError):legacy.main()
 def test_legacy_entrypoint_preserves_nonzero_exit(self):
  legacy=module('docs/gb17/run_checks.py','p3_nonzero')
  with patch.object(sys,'argv',['legacy','gb17','--output','external.json']),patch.object(legacy.runpy,'run_path',side_effect=SystemExit(1)):
   with self.assertRaises(SystemExit) as caught:legacy.main()
  self.assertEqual(caught.exception.code,1)
 def test_private_fixture_helper_remains_unchanged(self):
  before=ast.parse(git('show','03c535d:docs/gate-b-integration/run_acceptance.py').decode());after=ast.parse((ROOT/'docs/gate-b-integration/run_acceptance.py').read_text())
  helper=lambda tree:ast.dump(next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='private_fixture'),include_attributes=False)
  self.assertEqual(helper(before),helper(after))
 def test_recovery_document_uses_native_raw_string_and_preserves_safeguards(self):
  text=(ROOT/'docs/gb17-r1/OPERATOR_RECOVERY.md').read_text()
  self.assertIn("raw string 'qwen2.5:7b'",text);self.assertNotIn("json.dumps('qwen2.5:7b')",text)
  for phrase in ['mode=ro&immutable=1','rowcount == 1','-wal','separate authorized maintenance','never fabricate a new anchor']:self.assertIn(phrase,text)
  with tempfile.TemporaryDirectory() as d:
   original=Path(d)/'original.sqlite';copy=Path(d)/'staged.sqlite'
   with closing(sqlite3.connect(original)) as db:
    with db:db.executescript("CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT);INSERT INTO settings VALUES('active_model','qwen3.5:9b');INSERT INTO settings VALUES('review','keep');")
   digest=hashlib.sha256(original.read_bytes()).hexdigest()
   with closing(sqlite3.connect(original.as_uri()+'?mode=ro&immutable=1',uri=True)) as src,closing(sqlite3.connect(copy)) as dst:
    src.backup(dst)
    with dst:self.assertEqual(dst.execute("UPDATE settings SET value=? WHERE key='active_model'",('qwen2.5:7b',)).rowcount,1)
    self.assertEqual(dst.execute("SELECT value FROM settings WHERE key='active_model'").fetchone()[0],'qwen2.5:7b');self.assertEqual(dst.execute("SELECT value FROM settings WHERE key='review'").fetchone()[0],'keep')
   self.assertEqual(hashlib.sha256(original.read_bytes()).hexdigest(),digest)
 def test_missing_git_object_is_failure_not_skip(self):
  backend=module('docs/gb17-r1/run_checks.py','p3_missing_git')
  with self.assertRaises(subprocess.CalledProcessError):backend.git('cat-file','-e','0'*40)
 def test_port_writer_is_proposal_only_and_implementation_unchanged(self):
  self.assertEqual((ROOT/'tools/gate_b_port.py').read_bytes(),git('show','03c535d:tools/gate_b_port.py'))

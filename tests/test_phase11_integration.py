"""Independent offline Android contracts. All APKs are generated inert ZIP fixtures."""
import io,sqlite3,struct,unittest,zipfile
from contextlib import closing
from unittest.mock import patch
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.android_academy import attach_android_to_app
from mycyberai.android_academy.analyzer import ApkStaticAnalyzer
from mycyberai.android_academy.parser import parse_manifest_bytes
from mycyberai.android_academy.adaptive import AndroidAdaptiveTutor
import test_academy_integration as fixtures

def manifest(body='<application android:allowBackup="false"/>',sdk=28):
 return ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="qa.inert"><uses-sdk android:targetSdkVersion="%s"/>%s</manifest>'%(sdk,body)).encode()
def apk(xml=None,extras=(),compression=zipfile.ZIP_STORED):
 stream=io.BytesIO()
 with zipfile.ZipFile(stream,'w',compression=compression) as z:
  z.writestr('AndroidManifest.xml',manifest() if xml is None else xml)
  for name,data in extras:z.writestr(name,data)
 return stream.getvalue()

class AndroidArchiveContracts(unittest.TestCase):
 def test_valid_apk_hash_and_metadata(self):
  import hashlib
  data=apk();r=ApkStaticAnalyzer(data).analyze();self.assertEqual(r.package_name,'qa.inert');self.assertEqual(r.sha256_hash,hashlib.sha256(data).hexdigest())
 def test_traversal_rejected(self):
  for name in ['../escape','/absolute','C:/escape','..\\escape']:
   with self.subTest(name=name),self.assertRaises(ValueError):ApkStaticAnalyzer(apk(extras=[(name,b'x')])).analyze()
 def test_symlink_rejected(self):
  item=zipfile.ZipInfo('assets/link');item.external_attr=0o120777<<16
  with self.assertRaises(ValueError):ApkStaticAnalyzer(apk(extras=[(item,b'target')])).analyze()
 def test_bounded_bomb_rejected(self):
  with self.assertRaises(ValueError):ApkStaticAnalyzer(apk(extras=[('assets/repeat',b'0'*(2*1024*1024))],compression=zipfile.ZIP_DEFLATED)).analyze()
 def test_entry_limit_rejected(self):
  with patch('mycyberai.android_academy.analyzer.MAX_ZIP_ENTRIES',2),self.assertRaises(ValueError):ApkStaticAnalyzer(apk(extras=[('a',b''),('b',b'')])).analyze()
 def test_uncompressed_limit_rejected(self):
  with patch('mycyberai.android_academy.analyzer.MAX_UNCOMPRESSED_TOTAL',100),self.assertRaises(ValueError):ApkStaticAnalyzer(apk()).analyze()
 def test_input_limit_rejected(self):
  with patch('mycyberai.android_academy.analyzer.MAX_APK_SIZE',10),self.assertRaises(ValueError):ApkStaticAnalyzer(apk())
 def test_corrupt_zip_rejected(self):
  with self.assertRaises(ValueError):ApkStaticAnalyzer(b'not an apk').analyze()
 def test_duplicate_manifest_rejected(self):
  with self.assertRaises(ValueError):ApkStaticAnalyzer(apk(extras=[('AndroidManifest.xml',manifest())])).analyze()
 def test_malformed_axml_rejected(self):
  with self.assertRaises(ValueError):parse_manifest_bytes(struct.pack('<HHI',3,8,8))
 def test_non_manifest_xml_rejected(self):
  with self.assertRaises(ValueError):ApkStaticAnalyzer(apk(b'<not_a_manifest/>')).analyze()
 def test_signature_filename_not_proof(self):
  r=ApkStaticAnalyzer(apk(extras=[('META-INF/FORGED.SF',b'not a signature')])).analyze();self.assertFalse(r.signing_info.has_v1_signature)
 def test_debug_text_not_certificate_issuer(self):
  r=ApkStaticAnalyzer(apk(extras=[('META-INF/FORGED.RSA',b'CN=Android Debug')])).analyze();self.assertIsNone(r.signing_info.issuer)
 def test_unknown_permission_not_normal(self):
  r=ApkStaticAnalyzer(apk(manifest('<uses-permission android:name="qa.signatureOnly"/><application/>'))).analyze();self.assertNotEqual(r.permissions[0].protection_level,'normal')
 def test_legacy_provider_export_default(self):
  r=parse_manifest_bytes(manifest('<application><provider android:name=".Legacy"/></application>',16));self.assertTrue(r.providers[0]['exported'])
 def test_inherited_permission(self):
  r=parse_manifest_bytes(manifest('<application android:permission="qa.guard"><activity android:name=".A" android:exported="true"/></application>'));self.assertEqual(r.activities[0]['permission'],'qa.guard')
 def test_cleartext_default_target27(self):
  self.assertTrue(parse_manifest_bytes(manifest('<application/>',27)).uses_cleartext_traffic)

class AndroidTeachingContracts(unittest.TestCase):
 def test_repeated_xx_changes_content(self):
  t=AndroidAdaptiveTutor();a=t.process_message('u','x.x');b=t.process_message('u','x.x');self.assertNotEqual(a['summary'],b['summary'])
 def test_side_question_returns_parent(self):
  t=AndroidAdaptiveTutor();a=t.process_message('u','start');t.process_message('u','Explain permissions');self.assertEqual(t.process_message('u','go back')['lesson_id'],a['lesson_id'])
 def test_self_report_not_mastery(self):
  self.assertEqual(AndroidAdaptiveTutor().process_message('u','I understand')['action'],'verify_comprehension')

class AndroidAppContracts(unittest.TestCase):
 setUp=fixtures.AcademyIntegrationTests.setUp
 def test_navigation_assets_csp(self):
  r=self.c.get('/');self.assertIn('href="/static/android_academy.html"',r.text);self.assertNotIn('unsafe-inline',r.headers['content-security-policy'])
  for n in ['android_academy.html','android_academy.js','android_academy.css']:self.assertEqual(self.c.get('/static/'+n).status_code,200)
 def test_catalog_access_inert(self):
  lessons=self.c.get('/api/android/lessons').json();self.assertEqual(len(lessons),12)
  for l in lessons:self.assertEqual(self.c.get('/api/android/lessons/'+l['lesson_id']).status_code,200)
  labs=self.c.get('/api/android/labs').json();self.assertEqual(len(labs),7)
  for l in labs:self.assertIn('SIMULATION',l['safety_notice']);self.assertEqual(self.c.get('/api/android/labs/'+l['lab_id']).status_code,200)
  self.assertEqual(self.c.get('/api/academy/paths').status_code,200);self.assertEqual(self.c.get('/api/supervised/exercises').status_code,200);self.assertEqual(self.model.calls,[])
 def test_scoped_adapter_repeat_mount(self):
  n=len(self.app.routes);attach_android_to_app(self.app);self.assertEqual(len(self.app.routes),n);self.assertEqual(self.app.state.android_progress.db_path,self.db+'.android.sqlite3')
 def test_restart_preserves_progress_analysis(self):
  l=self.c.get('/api/android/lessons').json()[0]['lesson_id'];self.assertEqual(self.c.post('/api/android/lessons/'+l+'/complete').status_code,200)
  r=self.c.post('/api/android/analyze/upload',content=apk());self.assertEqual(r.status_code,200,r.text);before=self.c.get('/api/android/progress').json()
  for _ in range(2):
   with TestClient(create_app(self.settings,self.model)) as c:self.assertEqual(c.get('/api/android/progress').json(),before)
  with closing(sqlite3.connect(self.db+'.android.sqlite3')) as db:self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok');self.assertEqual(db.execute('SELECT COUNT(*) FROM apk_analyses').fetchone()[0],1)
 def test_restart_preserves_android_context(self):
  target=self.c.get('/api/android/lessons').json()[-1]['lesson_id'];self.c.post('/api/android/chat',json={'message':'start','current_lesson_id':target})
  with TestClient(create_app(self.settings,self.model)) as c:self.assertEqual(c.post('/api/android/chat',json={'message':'x.x'}).json()['lesson_id'],target)
 def test_invalid_tier_rejected(self):
  l=self.c.get('/api/android/lessons').json()[0]['lesson_id'];self.assertEqual(self.c.post('/api/android/lessons/'+l+'/complete?tier=madeup').status_code,422)
 def test_bad_base64_rejected(self):
  self.assertEqual(self.c.post('/api/android/analyze/synthetic',json={'apk_base64':'%%%'}).status_code,400)
 def test_foreign_origin_denied(self):
  self.assertEqual(self.c.post('/api/android/analyze/upload',content=apk(),headers={'Origin':'https://untrusted.example'}).status_code,403)
 def test_live_routes_absent(self):
  for p in ['/api/android/adb','/api/android/execute','/api/android/connect']:self.assertEqual(self.c.post(p,json={}).status_code,404)
  self.assertEqual(self.model.calls,[])

class AndroidGradingContracts(unittest.TestCase):
 def test_negated_criteria_not_passed(self):
  from mycyberai.android_academy.labs import get_all_labs,evaluate_submission
  from mycyberai.android_academy.models import LabSubmission
  lab=get_all_labs()[0];wrong=' '.join('There is no '+str(v)+' and it is not a problem.' for v in lab.solution_criteria.values())
  self.assertFalse(evaluate_submission(LabSubmission(lab_id=lab.lab_id,answers={'analysis':wrong})).passed)

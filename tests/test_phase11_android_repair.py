"""Adversarial offline Android repairs: deterministic fixtures, no devices, sockets or models."""
import asyncio,base64,io,json,random,sqlite3,struct,unittest,zipfile
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.requests import Request
from mycyberai.api import create_app
from mycyberai.android_academy.parser import BinaryAxmlParser,parse_manifest_bytes
from mycyberai.android_academy.analyzer import ApkStaticAnalyzer
from mycyberai.android_academy.labs import get_all_labs,evaluate_submission,_RELATIONS
from mycyberai.android_academy.models import LabSubmission
from mycyberai.android_academy.adaptive import AndroidAdaptiveTutor
from mycyberai.android_academy.routes import _bounded_body
from test_phase11_integration import apk,manifest
import test_academy_integration as fixtures

# Standard ResXMLTree layouts, including namespace-qualified booleans and SDK values.
def axml(utf8=False,legacy=False):
 strings=['manifest','package','qa.binary','uses-sdk','targetSdkVersion','application','debuggable','http://schemas.android.com/apk/res/android']
 data=b'';offsets=[]
 for text in strings:
  offsets.append(len(data));raw=text.encode('utf-8' if utf8 else 'utf-16le')
  data+=(bytes([len(text),len(raw)])+raw+b'\0') if utf8 else (struct.pack('<H',len(text))+raw+b'\0\0')
 data+=b'\0'*((-len(data))%4);start=28+4*len(strings)
 pool=struct.pack('<HHIIIIII',1,28,start+len(data),len(strings),0,0x100 if utf8 else 0,start,0)+b''.join(struct.pack('<I',x) for x in offsets)+data
 def node(name,attrs):
  body=b''.join(struct.pack('<IIIBBBI' if legacy else '<IIIHBBI',*a) for a in attrs)
  return struct.pack('<HHIIIIIHHHHHH',0x102,36 if legacy else 16,36+len(body),1,0xffffffff,0xffffffff,name,36 if legacy else 20,20,len(attrs),0,0,0)+body
 def end(name):return struct.pack('<HHIIIII',0x103,16,24,1,0xffffffff,0xffffffff,name)
 chunks=pool+node(0,[(0xffffffff,1,2,8,0,3,2)])+node(3,[(7,4,0xffffffff,8,0,0x10,34)])+end(3)+node(5,[(7,6,0xffffffff,8,0,0x12,1)])+end(5)+end(0)
 return struct.pack('<HHI',3,8,len(chunks)+8)+chunks

class AndroidParserRepairTests(unittest.TestCase):
 def test_binary_apk_utf16(self):
  report=ApkStaticAnalyzer(apk(axml())).analyze();self.assertEqual(report.package_name,'qa.binary');self.assertEqual(report.target_sdk_version,34);self.assertTrue(report.is_debuggable)
 def test_binary_apk_utf8(self):
  r=parse_manifest_bytes(axml(True));self.assertEqual(r.package_name,'qa.binary');self.assertTrue(r.is_debuggable)
 def test_legacy_synthetic_is_explicitly_labeled(self):
  r=ApkStaticAnalyzer(apk(axml(legacy=True))).analyze();self.assertTrue(any('Nonstandard legacy' in x for x in r.analysis_notes));self.assertFalse(r.signing_info.has_v1_signature)
 def test_every_truncation_rejected(self):
  data=axml()
  for cut in range(len(data)):
   with self.subTest(cut=cut),self.assertRaises(ValueError):BinaryAxmlParser(data[:cut]).parse()
 def test_chunk_bounds_and_string_offsets_rejected(self):
  for position,value in [(4,8),(12,0xffffffff),(16,0xffffffff),(36,0xffffffff)]:
   data=bytearray(axml());struct.pack_into('<I',data,position,value)
   with self.subTest(position=position),self.assertRaises(ValueError):BinaryAxmlParser(bytes(data)).parse()
 def test_seeded_mutations_never_escape_as_struct_or_index_errors(self):
  rng=random.Random(11);seed=axml()
  for _ in range(250):
   data=bytearray(seed);data[rng.randrange(len(data))]=rng.randrange(256)
   try:BinaryAxmlParser(bytes(data)).parse()
   except ValueError:pass
 def test_dtd_rejected(self):
  with self.assertRaises(ValueError):parse_manifest_bytes(b'<!DOCTYPE manifest [<!ENTITY a "x">]><manifest package="&a;"/>')
 def test_excessive_plain_tree_depth_rejected(self):
  with self.assertRaises(ValueError):parse_manifest_bytes(b'<manifest>'+b'<a>'*130+b'</a>'*130+b'</manifest>')
 def test_unresolved_boolean_never_reported_safe(self):
  with self.assertRaises(ValueError):parse_manifest_bytes(manifest('<application android:debuggable="@bool/debug"/>'))
 def test_provider_and_cleartext_target_boundaries(self):
  for sdk,exported,cleartext in [(16,True,True),(17,False,True),(27,False,True),(28,False,False)]:
   r=parse_manifest_bytes(manifest('<application><provider android:name=".P"/></application>',sdk));self.assertEqual(r.providers[0]['exported'],exported);self.assertEqual(r.uses_cleartext_traffic,cleartext)
 def test_sdk_order_does_not_change_policy(self):
  r=parse_manifest_bytes(b'<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application/><uses-sdk android:targetSdkVersion="28"/></manifest>');self.assertFalse(r.uses_cleartext_traffic)
 def test_target31_missing_required_exported_rejected(self):
  with self.assertRaises(ValueError):parse_manifest_bytes(manifest('<application><activity android:name=".A"><intent-filter/></activity></application>',31))
 def test_vendor_namespace_cannot_assert_android_flag(self):
  r=parse_manifest_bytes(b'<manifest xmlns:fake="https://invalid.example"><application fake:debuggable="true"/></manifest>');self.assertFalse(r.is_debuggable)

 def test_unresolved_sdk_does_not_assume_legacy_defaults(self):
  with self.assertRaises(ValueError):parse_manifest_bytes(manifest('<application/>').replace(b'targetSdkVersion="28"',b'targetSdkVersion="@integer/sdk"'))
 def test_compiled_boolean_value_wins_over_untrusted_raw_text(self):
  data=bytearray(axml());node=data.rfind(b'\x02\x01\x10\x00');struct.pack_into('<I',data,node+44,2)
  self.assertTrue(parse_manifest_bytes(bytes(data)).is_debuggable)

 def test_aliasing_string_pool_cannot_amplify_decoded_memory(self):
  raw=struct.pack('<H',512)+('x'*512).encode('utf-16le')+b'\0\0';start=28+64*4
  pool=struct.pack('<HHIIIIII',1,28,start+len(raw),64,0,0,start,0)+b'\0'*(64*4)+raw
  data=struct.pack('<HHI',3,8,8+len(pool))+pool
  with patch('mycyberai.android_academy.parser.MAX_MANIFEST_BYTES',4096),self.assertRaisesRegex(ValueError,'decoded string budget'):BinaryAxmlParser(data).parse()

 def test_ambiguous_manifest_declarations_rejected(self):
  for body in [b'<manifest><uses-sdk/><uses-sdk/></manifest>',b'<manifest><application/><application/></manifest>',b'<manifest xmlns:x="https://invalid.example"><x:uses-sdk/></manifest>']:
   with self.subTest(body=body),self.assertRaises(ValueError):parse_manifest_bytes(body)

class AndroidArchiveRepairTests(unittest.TestCase):
 def test_directory_limits_precede_zipfile_allocation(self):
  data=bytearray(apk());end=data.rfind(b'PK\x05\x06');struct.pack_into('<HH',data,end+8,60000,60000)
  with patch('mycyberai.android_academy.analyzer.zipfile.ZipFile',side_effect=AssertionError('must not allocate')),self.assertRaises(ValueError):ApkStaticAnalyzer(bytes(data)).analyze()
 def test_spoofed_directory_count_rejected(self):
  data=bytearray(apk());end=data.rfind(b'PK\x05\x06');struct.pack_into('<HH',data,end+8,0,0)
  with self.assertRaises(ValueError):ApkStaticAnalyzer(bytes(data)).analyze()
 def test_all_metadata_checked_before_any_member_read(self):
  data=apk()
  with patch('mycyberai.android_academy.analyzer.MAX_UNCOMPRESSED_TOTAL',100),patch('zipfile.ZipFile.open',side_effect=AssertionError('must not decompress')),self.assertRaises(ValueError):ApkStaticAnalyzer(data).analyze()
 def test_duplicate_canonical_member_rejected(self):
  with self.assertRaises(ValueError):ApkStaticAnalyzer(apk(extras=[('./AndroidManifest.xml',manifest())])).analyze()
 def test_encrypted_members_rejected(self):
  data=bytearray(apk());pos=data.find(b'PK\x01\x02');struct.pack_into('<H',data,pos+8,1)
  with self.assertRaises(ValueError):ApkStaticAnalyzer(bytes(data)).analyze()
 def test_signing_artifacts_never_verify_identity(self):
  r=ApkStaticAnalyzer(apk(extras=[('META-INF/FAKE.RSA',b'CN=Android Debug'),('META-INF/FAKE.SF',b'not a signature')])).analyze();self.assertFalse(r.signing_info.has_v1_signature);self.assertFalse(r.signing_info.is_debug_cert);self.assertIsNone(r.signing_info.issuer);self.assertEqual(r.signing_info.details['verification_status'],'NOT_PERFORMED')
  marker=next(f for f in r.findings if f.finding_id=='AND-SEC-009');self.assertEqual(marker.confidence.value,'HEURISTIC');self.assertIn('Unverified',marker.title)
 def test_absent_v1_not_called_unsigned(self):
  r=ApkStaticAnalyzer(apk()).analyze();finding=next(f for f in r.findings if f.finding_id=='AND-SEC-010');self.assertIn('does not establish',finding.explanation)

 def test_nul_filename_rejected_before_zipinfo_truncation(self):
  data=bytearray(apk());pos=data.find(b'PK\x01\x02');data[pos+46]=0
  with patch('mycyberai.android_academy.analyzer.zipfile.ZipFile',side_effect=AssertionError('must not allocate')),self.assertRaisesRegex(ValueError,'NUL'):ApkStaticAnalyzer(bytes(data)).analyze()

class AndroidGradingRepairTests(unittest.TestCase):
 def grade(self,ident,text):return evaluate_submission(LabSubmission(lab_id=ident,answers={'analysis':text}))
 def test_all_catalog_labs_have_explicit_relations(self):
  self.assertEqual(set(_RELATIONS),{l.lab_id for l in get_all_labs()})
  for lab in get_all_labs():self.assertEqual(set(_RELATIONS[lab.lab_id]),set(lab.solution_criteria))
 def test_keyword_dumps_and_denials_fail_every_lab(self):
  for lab in get_all_labs():
   terms=list(lab.solution_criteria.values())
   for text in [' '.join(terms),' '.join('There is no '+t+' and it is not a problem.' for t in terms)]:
    with self.subTest(lab=lab.lab_id,text=text):self.assertFalse(self.grade(lab.lab_id,text).passed)
 def test_uncertain_answer_does_not_grant_mastery(self):
  text="Maybe debuggable is active. Maybe an attacker can attach a debugger. Maybe android:debuggable='false' is required."
  self.assertFalse(self.grade('sim_debuggable_leak',text).passed)
 def test_unrelated_relationships_fail(self):
  self.assertFalse(self.grade('sim_debuggable_leak',"The debuggable is a color. The debugger is a fruit. android:debuggable='false' is bad.").passed)
 def test_contradictory_remediation_fails(self):
  text="The debuggable flag is enabled. An attacker can attach a debugger. android:debuggable='false' is required, but keep android:debuggable='true'."
  self.assertFalse(self.grade('sim_debuggable_leak',text).passed)
 def test_valid_positive_answers_for_all_labs(self):
  answers={
   'sim_debuggable_leak':"The debuggable flag is active. An attacker can attach a debugger to dump memory. Set android:debuggable='false' as required.",
   'sim_exported_receiver':"The receiver is exported true and unprotected. CouponReceiver receives external broadcast requests. Add a permission to protect the receiver.",
   'sim_cleartext_traffic':"The usescleartexttraffic setting is true. HTTP traffic is unencrypted plaintext. Switch to HTTPS to protect traffic.",
   'sim_insecure_backup':"The allowbackup flag is true. An attacker can use adb backup to copy data. Set allowbackup to false.",
   'sim_hardcoded_secrets':"The secret is embedded in client code. The sk_live value is an exposed key. Move this secret to the backend server.",
   'sim_insecure_provider':"The provider is exported and unprotected. SQL injection can alter the query through input. Require a permission to protect access.",
   'sim_webview_js_enabled':"The javascriptinterface exposes bridge methods to untrusted pages. The target_url is untrusted external intent input. Use a whitelist to restrict validated hosts."}
  for ident,text in answers.items():
   with self.subTest(ident=ident):self.assertTrue(self.grade(ident,text).passed,self.grade(ident,text).model_dump())

class AndroidPersistenceRepairTests(unittest.TestCase):
 setUp=fixtures.AcademyIntegrationTests.setUp
 def test_explicit_selection_and_history_survive_restart(self):
  lessons=self.c.get('/api/android/lessons').json();target=lessons[-1]['lesson_id'];self.assertEqual(self.c.post('/api/android/chat/select',json={'lesson_id':target,'tier':'advanced'}).status_code,200)
  self.c.post('/api/android/chat',json={'message':'x.x'})
  before=self.c.get('/api/android/chat/context').json()
  with TestClient(create_app(self.settings,self.model)) as c:self.assertEqual(c.get('/api/android/chat/context').json(),before)
  self.assertEqual(before['active_lesson_id'],target);self.assertEqual(before['active_tier'],'advanced');self.assertEqual(len(before['messages']),2);self.assertEqual(self.c.get('/api/android/progress').json()['total_lessons_completed'],0)
 def test_quiz_lab_and_reading_rows_survive_initialization(self):
  store=self.app.state.android_progress;store.record_quiz_attempt('u','android_sandboxing','q',0,True);store.record_lab_completion('u','sim_debuggable_leak',True,100);store.record_lesson_completion('u','android_sandboxing','beginner');before=store.get_user_progress('u')
  for _ in range(3):self.assertEqual(create_app(self.settings,self.model).state.android_progress.get_user_progress('u'),before)
 def test_failed_context_transaction_rolls_back(self):
  store=self.app.state.android_progress
  with self.assertRaises(RuntimeError):
   with store.tutor_turn('u') as state:state['active_lesson_id']='wrong';raise RuntimeError('fixture rollback')
  self.assertEqual(store.tutor_context('u'),{})
 def test_concurrent_apps_serialize_confusion_progress(self):
  first=self.app.state.android_tutor;other=create_app(self.settings,self.model).state.android_tutor
  with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(lambda t:t.process_message('u','x.x'),[first,other]))
  self.assertNotEqual(results[0]['summary'],results[1]['summary']);self.assertEqual(self.app.state.android_progress.tutor_context('u')['consecutive_simplifications'],2)
 def test_three_confusions_and_exhaustion_are_honest(self):
  t=AndroidAdaptiveTutor();r=[t.process_message('u','x.x') for _ in range(4)];self.assertEqual(len({x['summary'] for x in r}),4);self.assertTrue(r[-1]['ladder_exhausted'])
 def test_invalid_selection_never_completes_or_changes_state(self):
  before=self.c.get('/api/android/chat/context').json();self.assertEqual(self.c.post('/api/android/chat/select',json={'lesson_id':'nonexistent'}).status_code,422);self.assertEqual(self.c.get('/api/android/chat/context').json(),before)
 def test_unknown_lab_does_not_pollute_progress(self):
  self.assertEqual(self.c.post('/api/android/labs/submit',json={'lab_id':'does-not-exist'}).status_code,404)
  with closing(sqlite3.connect(self.db+'.android.sqlite3')) as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM lab_progress').fetchone()[0],0)
 def test_oversized_upload_rejected_before_analysis(self):
  with patch('mycyberai.android_academy.routes.MAX_APK_SIZE',8),patch('mycyberai.android_academy.routes.ApkStaticAnalyzer',side_effect=AssertionError('no analysis')):self.assertEqual(self.c.post('/api/android/analyze/upload',content=b'x'*9).status_code,413)
 def test_oversized_base64_rejected_before_decode(self):
  with patch('mycyberai.android_academy.routes.MAX_APK_SIZE',8),patch('mycyberai.android_academy.routes.base64.b64decode',side_effect=AssertionError('no decode')):self.assertEqual(self.c.post('/api/android/analyze/synthetic',json={'apk_base64':'A'*20}).status_code,413)
 def test_chunked_body_stops_at_limit(self):
  calls=[]
  async def receive():calls.append(1);return {'type':'http.request','body':b'x'*20,'more_body':True}
  req=Request({'type':'http','headers':[]},receive)
  with self.assertRaises(HTTPException) as caught:asyncio.run(_bounded_body(req,32))
  self.assertEqual(caught.exception.status_code,413);self.assertEqual(len(calls),2)

 def test_side_question_bookmark_survives_restart(self):
  t=self.app.state.android_tutor;t.process_message('u','start','android_sandboxing');side=t.process_message('u','What is a webview?')
  self.assertEqual(side['action'],'side_question_answered')
  restored=create_app(self.settings,self.model).state.android_tutor
  self.assertEqual(restored.process_message('u','go back')['lesson_id'],'android_sandboxing')

 def test_legacy_completion_and_grades_are_preserved_without_current_credit(self):
  # Insert the pre-repair schema into a separate disposable database.
  path=self.db+'.legacy'
  with closing(sqlite3.connect(path)) as db:
   db.executescript("CREATE TABLE lesson_progress(user_id TEXT,lesson_id TEXT,tier TEXT,completed_at TEXT,PRIMARY KEY(user_id,lesson_id)); CREATE TABLE lab_progress(user_id TEXT,lab_id TEXT,passed INTEGER,score INTEGER,completed_at TEXT,PRIMARY KEY(user_id,lab_id)); INSERT INTO lesson_progress VALUES('u','android_sandboxing','beginner','old-reading'); INSERT INTO lab_progress VALUES('u','sim_debuggable_leak',1,100,'old-grade');");db.commit()
  from mycyberai.android_academy.progress import ProgressStore
  for _ in range(3):
   store=ProgressStore(path);progress=store.get_user_progress('u');self.assertEqual(progress['total_lessons_completed'],0);self.assertEqual(progress['total_labs_passed'],0)
   self.assertEqual(len(progress['legacy_completed_lessons']),1);self.assertEqual(progress['legacy_lab_results'][0]['score'],100)
  with closing(sqlite3.connect(path)) as db:
   self.assertEqual(tuple(db.execute('SELECT tier,completed_at FROM lesson_progress').fetchone()),('beginner','old-reading'));self.assertEqual(tuple(db.execute('SELECT passed,score,completed_at FROM lab_progress').fetchone()),(1,100,'old-grade'))
  store.record_lesson_completion('u','android_sandboxing','beginner');store.record_lab_completion('u','sim_debuggable_leak',True,100)
  self.assertEqual(store.get_user_progress('u')['total_lessons_completed'],1);self.assertEqual(store.get_user_progress('u')['total_labs_passed'],1)

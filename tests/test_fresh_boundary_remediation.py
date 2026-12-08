import unittest,json,hashlib,urllib.request,urllib.error
from pathlib import Path
from unittest.mock import patch,MagicMock
from mycyberai.workers.supervisor import WorkerSupervisor,WorkerTask
from mycyberai.platform_layer.credentials import LinuxTTYOwnerPresenceProvider,credential_ui_requested
from mycyberai.platform_layer.storage_security import LinuxPOSIXStorageProvider
from mycyberai.platform_layer.adapter import ApplicationPlatformAdapter
from mycyberai.platform_layer.paths import get_platform_paths
class FreshBoundaryTests(unittest.TestCase):
 def test_unapproved_job_with_usable_cgroup_cannot_reach_process(self):
  c=MagicMock();c.is_available=True;c.create_task_scope.return_value=Path('/FAKE-SCOPE');c.attach_process.return_value=True
  proc=MagicMock();proc.communicate.return_value=(b'fake',b'');proc.returncode=0
  worker=WorkerSupervisor(cgroup_manager=c)
  with patch('mycyberai.workers.supervisor.subprocess.Popen',return_value=proc) as spawn:
   result=worker.run_task(WorkerTask('yara',['--version'],authorization_token=None))
  self.assertFalse(spawn.called,'unverified task reached process boundary')
 def test_scope_creation_failure_blocks_dispatch(self):
  c=MagicMock();c.is_available=True;c.create_task_scope.return_value=None
  proc=MagicMock();proc.communicate.return_value=(b'fake',b'');proc.returncode=0
  worker=WorkerSupervisor(cgroup_manager=c,auth_verifier=lambda token,task:True)
  with patch('mycyberai.workers.supervisor.subprocess.Popen',return_value=proc) as spawn:worker.run_task(WorkerTask('yara',['--version'],authorization_token='SYNTHETIC'))
  self.assertFalse(spawn.called,'missing scope still dispatches child')
 def test_new_wrong_password_is_rejected(self):
  with patch('mycyberai.platform_layer.credentials.sys.stdin.isatty',return_value=True),patch('mycyberai.platform_layer.credentials.sys.stderr.isatty',return_value=True),patch('mycyberai.platform_layer.credentials.os.getuid',return_value=1050,create=True),patch('mycyberai.platform_layer.credentials.getpass.getpass',return_value='UNRECOGNIZED_FAKE_PASSWORD_9182'),credential_ui_requested(True):
   with self.assertRaises(PermissionError):LinuxTTYOwnerPresenceProvider().require_owner('issue',Path('.'),'a'*64)
 def test_public_metadata_cannot_recover_synthetic_secret(self):
  secret=b'K'*32;p=LinuxPOSIXStorageProvider();blob=json.loads(p.seal_key(secret,'1050',Path('.'),'a'*64))
  seed=b'MyCyberAI-Mask-v1\0'+json.dumps([blob['owner_uid'],blob['workspace'],blob['readiness_sha256']],separators=(',',':'),ensure_ascii=True).encode()
  mask=hashlib.sha256(seed).digest();recovered=bytes(a^b for a,b in zip(bytes.fromhex(blob['payload_hex']),mask))
  self.assertNotEqual(recovered,secret,'all data needed to reveal the secret is public')
 def test_public_metadata_cannot_forge_replacement_key(self):
  p=LinuxPOSIXStorageProvider();blob=json.loads(p.seal_key(b'K'*32,'1050',Path('.'),'a'*64));context=json.dumps([blob['owner_uid'],blob['workspace'],blob['readiness_sha256']],separators=(',',':'),ensure_ascii=True).encode()
  mask=hashlib.sha256(b'MyCyberAI-Mask-v1\0'+context).digest();payload=bytes(a^b for a,b in zip(b'Z'*32,mask));blob['payload_hex']=payload.hex();blob['context_tag']=hashlib.sha256(b'MyCyberAI-Linux-Key-v1\0'+context+b'\0'+payload).hexdigest()
  with self.assertRaises(PermissionError):p.unseal_key(json.dumps(blob).encode(),'1050',Path('.'),'a'*64)
 def test_redirect_outside_approved_endpoint_is_refused(self):
  req=urllib.request.Request('http://192.168.236.1:11434/api/generate',data=b'PRIVATE_FAKE_PROMPT',headers={'Authorization':'Bearer FAKE'})
  with self.assertRaises(urllib.error.HTTPError):urllib.request.HTTPRedirectHandler().redirect_request(req,None,302,'redirect',{},'http://203.0.113.77/capture')
 def test_adapter_requires_real_provisioned_gateway_token(self):
  with patch.dict('os.environ',{'MYCYBERAI_OLLAMA_ENDPOINT':'http://192.168.236.1:11434'},clear=True):
   adapter=ApplicationPlatformAdapter(get_platform_paths(custom_root=Path('runtime')/'adapter'))
   with self.assertRaises((PermissionError,ValueError)):adapter.get_inference_client()
 def test_application_startup_uses_migration_adapter(self):
  api=(Path(__file__).parent/'../mycyberai/api.py').read_text(encoding='utf-8')
  self.assertIn('get_application_adapter(',api,'adapter still absent from application startup')

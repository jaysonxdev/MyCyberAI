import unittest,json,io,urllib.request
from pathlib import Path
from unittest.mock import patch,MagicMock
from mycyberai.workers.supervisor import WorkerSupervisor,WorkerTask,WorkerStatus
from mycyberai.workers.catalog import get_default_catalog
from mycyberai.platform_layer.credentials import LinuxTTYOwnerPresenceProvider,credential_ui_requested
from mycyberai.platform_layer.storage_security import LinuxPOSIXStorageProvider
from mycyberai.platform_layer.paths import get_platform_paths
from mycyberai.inference.client import RemoteOllamaClient,InferenceError
from mycyberai.inference.models import InferenceRequest
from mycyberai.isolation.policy import NetworkPolicyEngine
class ReviewSecurity(unittest.TestCase):
 def manager(self,available=False):
  m=MagicMock();m.is_available=available;m.create_task_scope.return_value=Path('/synthetic-scope');return m
 def proc(self):
  p=MagicMock();p.pid=424242;p.returncode=0;p.communicate.return_value=(b'fixture',b'');return p
 def run_fake(self,task,manager=None,proc=None):
  p=proc or self.proc();s=WorkerSupervisor(cgroup_manager=manager or self.manager())
  with patch('mycyberai.workers.supervisor.subprocess.Popen',return_value=p) as spawn:
   result=s.run_task(task)
  return s,result,spawn,p
 def test_missing_approval_must_not_spawn(self):
  for token in [None,'fabricated-token']:
   with self.subTest(token=token):
    s,result,spawn,p=self.run_fake(WorkerTask('yara',['--version'],authorization_token=token))
    self.assertFalse(spawn.called,'No independent owner approval was verified')
 def test_default_python_is_not_an_unrestricted_network_escape(self):
  s,result,spawn,p=self.run_fake(WorkerTask('python',['-c',"__import__('socket').socket()"]));self.assertFalse(spawn.called)
 def test_missing_cgroup_must_not_spawn(self):
  s,result,spawn,p=self.run_fake(WorkerTask('yara',['--version']));self.assertFalse(spawn.called)
 def test_failed_cgroup_attachment_must_not_report_completed(self):
  m=self.manager(True);m.attach_process.return_value=False
  s,result,spawn,p=self.run_fake(WorkerTask('yara',['--version']),m);self.assertNotEqual(result.status,WorkerStatus.COMPLETED)
 def test_child_exception_must_terminate_child(self):
  p=self.proc();p.communicate.side_effect=OSError('synthetic read failure')
  s,result,spawn,p=self.run_fake(WorkerTask('yara',['--version']),proc=p);self.assertTrue(p.kill.called or p.terminate.called)
 def test_normal_exit_must_cleanup_descendants(self):
  m=self.manager(True);s,result,spawn,p=self.run_fake(WorkerTask('yara',['--version']),m);self.assertTrue(m.kill_scope.called)
 def test_cancel_must_kill_cgroup(self):
  m=self.manager(True);s=WorkerSupervisor(cgroup_manager=m);s._active_processes['t']=self.proc()
  with patch.object(s,'_terminate_process_group') as kill:s.cancel_task('t')
  self.assertIsNotNone(kill.call_args.args[1] if len(kill.call_args.args)>1 else None)
 def test_worker_must_drop_to_separate_identity(self):
  s,result,spawn,p=self.run_fake(WorkerTask('yara',['--version']));self.assertTrue('user' in spawn.call_args.kwargs or 'uid' in spawn.call_args.kwargs)
 def test_incorrect_password_must_not_authenticate(self):
  with patch('mycyberai.platform_layer.credentials.sys.stdin.isatty',return_value=True),patch('mycyberai.platform_layer.credentials.sys.stderr.isatty',return_value=True),patch('mycyberai.platform_layer.credentials.os.getuid',return_value=1050,create=True),patch('mycyberai.platform_layer.credentials.getpass.getpass',return_value='KNOWN_WRONG_SYNTHETIC_PASSWORD'),credential_ui_requested(True):
   with self.assertRaises(PermissionError):LinuxTTYOwnerPresenceProvider().require_owner('issue',Path('.'),'a'*64)
 def test_payload_replacement_must_be_detected(self):
  p=LinuxPOSIXStorageProvider();blob=json.loads(p.seal_key(b'A'*32,'1050',Path('.'),'a'*64));blob['payload_hex']=(b'B'*32).hex()
  with self.assertRaises(PermissionError):p.unseal_key(json.dumps(blob).encode(),'1050',Path('.'),'a'*64)
 def test_envelope_must_not_disclose_key(self):
  blob=LinuxPOSIXStorageProvider().seal_key(b'A'*32,'1050',Path('.'),'a'*64);self.assertNotIn((b'A'*32).hex().encode(),blob)
 def test_directory_protection_failure_must_surface(self):
  paths=get_platform_paths(custom_root=Path('runtime')/'permissions')
  with patch('mycyberai.platform_layer.paths.is_linux',return_value=True),patch('mycyberai.platform_layer.paths.os.chmod',side_effect=PermissionError('synthetic')):
   with self.assertRaises(PermissionError):paths.ensure_directories()
 def test_unapproved_endpoint_must_be_refused(self):
  with self.assertRaises(ValueError):RemoteOllamaClient(endpoint='http://203.0.113.10:11434',opener=MagicMock())
 def test_remote_authentication_must_not_be_optional(self):
  with self.assertRaises(ValueError):RemoteOllamaClient(endpoint='http://192.168.236.1:11434',opener=MagicMock())
 def test_missing_model_identity_must_be_refused(self):
  op=MagicMock();response=MagicMock();response.status=200;response.read.return_value=b'{"response":"fixture","done":true}';op.open.return_value.__enter__.return_value=response
  with self.assertRaises(InferenceError):RemoteOllamaClient(opener=op).generate(InferenceRequest(prompt='fixture'))
 def test_redirect_must_not_forward_bearer_to_other_host(self):
  req=urllib.request.Request('http://192.168.236.1:11434/api/generate',data=b'{}',headers={'Authorization':'Bearer SYNTHETIC'})
  redirected=urllib.request.HTTPRedirectHandler().redirect_request(req,None,302,'Found',{},'http://203.0.113.10/stolen')
  self.assertIsNone(redirected.get_header('Authorization'))
 def test_resource_options_must_be_bounded(self):
  with self.assertRaises(ValueError):InferenceRequest(prompt='fixture',num_ctx=10**30,num_predict=-1,timeout_seconds=-5).validate()
 def test_worker_deny_all_must_not_accept_existing_external_flow(self):
  rules=NetworkPolicyEngine().generate_iptables_rules('lab_worker');self.assertFalse(any('ESTABLISHED,RELATED -j ACCEPT' in x for x in rules))
 def test_dual_stack_policy_must_include_ipv6(self):
  rules=NetworkPolicyEngine().generate_iptables_rules('lab_worker');self.assertTrue(any('ip6tables' in x for x in rules))
 def test_positive_unknown_tool_is_denied(self):
  s,result,spawn,p=self.run_fake(WorkerTask('not-a-tool',[]));self.assertFalse(spawn.called);self.assertEqual(result.status,WorkerStatus.REJECTED)
 def test_positive_network_catalog_flag_denies_nmap(self):
  s,result,spawn,p=self.run_fake(WorkerTask('nmap',['--version']));self.assertFalse(spawn.called);self.assertEqual(result.status,WorkerStatus.REJECTED)

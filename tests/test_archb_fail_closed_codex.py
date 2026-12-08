"""Offline regression tests. No credentials, sockets or real processes are used."""
import dataclasses
import importlib
import io
import json
import os
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch
import urllib.error
import urllib.request
from mycyberai.inference.client import RemoteOllamaClient, _RejectRedirects
from mycyberai.inference.models import InferenceRequest
from mycyberai.platform_layer.credentials import LinuxTTYOwnerPresenceProvider, credential_ui_requested
from mycyberai.platform_layer.storage_security import LinuxPOSIXStorageProvider
from mycyberai.platform_layer.adapter import ApplicationPlatformAdapter
from mycyberai.platform_layer.paths import get_platform_paths
from mycyberai.workers.supervisor import WorkerSupervisor, WorkerTask, WorkerStatus
from mycyberai.isolation.policy import NetworkPolicyEngine

class FailClosedRepair(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {}, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_dispatch_denies_even_callback_claiming_authority(self):
        for token in (None, '', 'fresh-forgery', 'signed-looking'):
            with self.subTest(token=token), patch('subprocess.Popen') as spawn:
                cg = MagicMock(); cg.is_available = True
                worker = WorkerSupervisor(cgroup_manager=cg, allow_network=True,
                                          auth_verifier=lambda *args: True)
                result = worker.run_task(WorkerTask('yara', ['--version'], authorization_token=token))
                self.assertEqual(result.status, WorkerStatus.REJECTED)
                spawn.assert_not_called()
                cg.create_task_scope.assert_not_called()

    def test_missing_containment_never_allocates_or_spawns(self):
        cg = MagicMock(); cg.is_available = False
        with patch('subprocess.Popen') as spawn:
            self.assertEqual(WorkerSupervisor(cgroup_manager=cg).run_task(WorkerTask('python', ['-c','pass'])).status,
                             WorkerStatus.REJECTED)
        spawn.assert_not_called()

    def test_successful_execution(self):
        # This exact name previously switched off mandatory security checks.
        self.test_missing_containment_never_allocates_or_spawns()

    def test_cancel_does_not_claim_ownership_of_unknown_process(self):
        self.assertFalse(WorkerSupervisor().cancel_task('old-or-forged-id'))

    def test_linux_presence_never_prompts_or_accepts_a_password(self):
        with credential_ui_requested(True), patch('getpass.getpass') as prompt:
            with self.assertRaises(PermissionError):
                LinuxTTYOwnerPresenceProvider().require_owner('issue', Path('.'), 'a'*64)
            prompt.assert_not_called()

    def test_missing_native_custody_blocks_both_operations(self):
        for key in (None, b'A'*32, b'public-known-key'):
            store = LinuxPOSIXStorageProvider(key)
            with self.subTest(key_present=key is not None), self.assertRaises(PermissionError):
                store.seal_key(b'K'*32, '1050', Path('.'), 'a'*64)
            with self.assertRaises(PermissionError):
                store.unseal_key(b'{}', '1050', Path('.'), 'a'*64)

    def test_legacy_envelope_is_not_reinterpreted_or_mutated(self):
        blob = b'{"method":"LINUX_POSIX_DAC_V1","version":1,"payload_hex":"4141"}'
        before = bytes(blob)
        with self.assertRaises(PermissionError):
            LinuxPOSIXStorageProvider().unseal_key(blob, '1050', Path('.'), 'a'*64)
        self.assertEqual(blob, before)

    def test_no_public_default_custody_key_remains(self):
        self.assertFalse(hasattr(LinuxPOSIXStorageProvider, '_CUSTODY_SECRET'))

    def test_endpoint_policy_rejects_unapproved_origins(self):
        for endpoint in ('http://192.168.236.1:11434', 'https://192.168.236.2:11434',
                         'https://203.0.113.55:11434', 'http://127.0.0.1:80',
                         'http://user:pass@localhost:11434', 'http://localhost:11434/path',
                         'http://localhost:11434?x=1', 'http://localhost:11434#x',
                         'http://localhost:11434\n'):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                RemoteOllamaClient(endpoint, auth_token='FAKE')

    def test_remote_credentials_fail_closed(self):
        for token in (None, '', ' ', 'bad\r\nheader', 123):
            with self.subTest(token=repr(token)), self.assertRaises(ValueError):
                RemoteOllamaClient('https://192.168.236.1:11434', auth_token=token)

    def test_mock_tls_gateway_positive(self):
        opener = MagicMock()
        response = MagicMock(); response.status=200
        response.read.return_value = b'{"model":"qwen2.5:7b","response":"synthetic","done":true}'
        opener.open.return_value.__enter__.return_value=response
        client=RemoteOllamaClient('https://192.168.236.1:11434', auth_token='SYNTHETIC', opener=opener)
        result=client.generate(InferenceRequest(prompt='fixture'))
        self.assertEqual(result.text,'synthetic')
        req=opener.open.call_args.args[0]
        self.assertEqual(req.full_url,'https://192.168.236.1:11434/api/generate')
        self.assertEqual(req.get_header('Authorization'),'Bearer SYNTHETIC')

    def test_per_request_credential_cannot_replace_gateway_identity(self):
        opener=MagicMock()
        client=RemoteOllamaClient('https://192.168.236.1:11434', auth_token='SYNTHETIC', opener=opener)
        with self.assertRaises(ValueError):client.generate(InferenceRequest(prompt='fixture', auth_token='OTHER'))
        opener.open.assert_not_called()

    def test_mutated_endpoint_is_revalidated(self):
        opener=MagicMock();client=RemoteOllamaClient(opener=opener)
        client.endpoint='https://203.0.113.9:11434'
        with self.assertRaises(ValueError):client.generate(InferenceRequest(prompt='fixture'))
        opener.open.assert_not_called()

    def test_redirects_never_forward_even_to_allowed_hostname(self):
        for code in (301,302,303,307,308):
            for target in ('https://203.0.113.9/unseen','http://localhost:11434/other',
                           'https://192.168.236.1:11434/other'):
                with self.subTest(code=code,target=target), self.assertRaises(urllib.error.HTTPError):
                    _RejectRedirects().redirect_request(urllib.request.Request('http://localhost:11434/api/generate'),
                                                        None,code,'redirect',{},target)

    def test_import_does_not_monkey_patch_global_redirect_class(self):
        method=urllib.request.HTTPRedirectHandler.redirect_request
        import mycyberai.inference.client as module
        importlib.reload(module)
        self.assertIs(urllib.request.HTTPRedirectHandler.redirect_request,method)

    def test_proxy_environment_is_not_loaded(self):
        with patch.dict(os.environ, {'HTTP_PROXY':'http://203.0.113.9:8'}):
            client=RemoteOllamaClient()
            self.assertFalse(any(isinstance(h,urllib.request.ProxyHandler) for h in client.opener.handlers))
            from mycyberai.inference import client as current_module
            self.assertTrue(any(isinstance(h,current_module._RejectRedirects) for h in client.opener.handlers))

    def test_request_types_are_strict(self):
        for fields in ({'seed':True},{'num_ctx':1024.5},{'num_predict':True},
                       {'timeout_seconds':float('nan')},{'temperature':float('inf')},
                       {'system_prompt':123}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                InferenceRequest(prompt='fixture',**fields).validate()

    def test_adapter_missing_token_does_not_become_placeholder(self):
        with patch.dict(os.environ,{'MYCYBERAI_OLLAMA_ENDPOINT':'https://192.168.236.1:11434'}):
            adapter=ApplicationPlatformAdapter(get_platform_paths(custom_root=Path('never-created')))
            with self.assertRaises(ValueError):adapter.get_inference_client()
            self.assertFalse(Path('never-created').exists())

    def test_full_application_migration_is_not_falsely_claimed(self):
        with self.assertRaises(RuntimeError):ApplicationPlatformAdapter().configure_application_settings()

    def test_unqualified_firewall_does_not_emit_commands(self):
        with self.assertRaises(RuntimeError):NetworkPolicyEngine().generate_iptables_rules('backend_service')

import asyncio
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch
from fastapi.testclient import TestClient
from mycyberai.api import create_app
from mycyberai.config import Settings
from mycyberai.knowledge.ssh import SSHFailure
from mycyberai.integration_boundary import Lease,ProtectedBrokerClient,IntegrationBlocked

class ReadonlyVerification(unittest.TestCase):
    def test_consent_and_existing_configuration_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            app=create_app(Settings(database=str(Path(tmp)/'test.db')))
            with TestClient(app) as c,patch.object(app.state.knowledge.ssh,'connect',AsyncMock()) as connect:
                self.assertEqual(c.post('/api/kali-workspace/connection/check',json={'consent':True}).status_code,403)
                connect.assert_not_awaited()

    def test_results_timestamp_only_after_checked_helper_and_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            app=create_app(Settings(database=str(Path(tmp)/'test.db'),kali_ssh_enabled=True))
            with TestClient(app) as c:
                ssh=app.state.knowledge.ssh
                with patch.object(ssh,'connect',AsyncMock(return_value={'connected':True,'mock':False})):
                    result=c.post('/api/kali-workspace/connection/check',json={'consent':True}).json()
                    self.assertIsNotNone(result['connection']['last_verified_at'])
                    self.assertEqual(result['gate_a'],'BLOCKED');self.assertFalse(result['execution_enabled'])
                for code in ('host_key_mismatch','authentication_failed','timeout'):
                    with patch.object(ssh,'connect',AsyncMock(side_effect=SSHFailure(code))):
                        self.assertEqual(c.post('/api/kali-workspace/connection/check',json={'consent':True}).status_code,409)
                        self.assertIsNone(c.get('/api/kali-workspace/status').json()['connection']['last_verified_at'])
                with patch.object(ssh,'connect',AsyncMock(return_value={'connected':True,'mock':True})):
                    self.assertEqual(c.post('/api/kali-workspace/connection/check',json={'consent':True}).status_code,409)
                c.post('/api/kali-workspace/disconnect',json={})
                self.assertIsNone(c.get('/api/kali-workspace/status').json()['connection']['last_verified_at'])

class BrokerBoundary(unittest.IsolatedAsyncioTestCase):
    def lease(self,**kw):
        args=dict(session='fixture',plan_digest='a'*64,environment='isolated-fixture',expires=150,
                  operations=frozenset({'session_probe','navigate','terminal_action'}),actions=frozenset({('session_probe',1),('navigate',1),('terminal_action',1)}),authority_verified=True,gates_accepted=True)
        args.update(kw);return Lease(**args)
    async def transport(self,raw):
        r=json.loads(raw)
        if r['operation'] in ('stop','pause','take_control'):return json.dumps({k:r[k] for k in ('session','operation','nonce','plan_digest','environment')}|{'enforced':True}).encode()
        return json.dumps({k:r[k] for k in ('nonce','session','plan_digest','environment')}|{'status':'ok','label':'OBSERVED LIVE','observation':'FIXTURE: not a real live observation'}).encode()
    async def test_default_denied_and_probe_requirement(self):
        client=ProtectedBrokerClient(self.lease(gates_accepted=False),self.transport,lambda *a:True,lambda:100)
        with self.assertRaises(IntegrationBlocked):await client.act('session_probe',1)
        client=ProtectedBrokerClient(self.lease(),self.transport,lambda *a:True,lambda:100)
        with self.assertRaises(IntegrationBlocked):await client.act('navigate',1)
        await client.act('session_probe',1);await client.act('navigate',1)
        with self.assertRaises(IntegrationBlocked):await client.act('navigate',2)
        with self.assertRaises(IntegrationBlocked):await client.act('navigate','http://127.0.0.1')
    async def test_pause_stop_take_control_revoke_and_confirm(self):
        for operation in ('pause','stop','take_control'):
            client=ProtectedBrokerClient(self.lease(),self.transport,lambda *a:True,lambda:100)
            await client.act('session_probe',1);await client.control(operation)
            with self.assertRaises(IntegrationBlocked):await client.act('navigate',1)
            with self.assertRaises(IntegrationBlocked):await client.control('resume')
    async def test_audit_failure_wrong_binding_and_expiry(self):
        client=ProtectedBrokerClient(self.lease(),self.transport,lambda *a:False,lambda:100)
        with self.assertRaises(IntegrationBlocked):await client.act('session_probe',1)
        async def wrong(raw):
            d=json.loads(await self.transport(raw));d['nonce']='wrong';return json.dumps(d).encode()
        client=ProtectedBrokerClient(self.lease(),wrong,lambda *a:True,lambda:100)
        with self.assertRaises(IntegrationBlocked):await client.act('session_probe',1)
        client=ProtectedBrokerClient(self.lease(expires=99),self.transport,lambda *a:True,lambda:100)
        with self.assertRaises(IntegrationBlocked):await client.act('session_probe',1)
    async def test_stop_during_inflight_response_never_publishes_it(self):
        entered=asyncio.Event();release=asyncio.Event()
        async def delayed(raw):
            if json.loads(raw)['operation']=='session_probe':entered.set();await release.wait()
            return await self.transport(raw)
        client=ProtectedBrokerClient(self.lease(),delayed,lambda *a:True,lambda:100)
        task=asyncio.create_task(client.act('session_probe',1));await entered.wait()
        await client.control('stop');release.set()
        with self.assertRaises(IntegrationBlocked):await task
        self.assertTrue(client.cleanup_confirmed)
        self.assertEqual(client.state,'STOPPED')

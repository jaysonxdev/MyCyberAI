import asyncio
import base64
import copy
from dataclasses import replace
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock
from mycyberai.live_teacher_authority import PublicAuthority,DOMAIN
from mycyberai.live_teacher_ssh import PinnedWhoamiSSH
from mycyberai.live_teacher import ARGV,PROTOCOL
from mycyberai.supervised import canonical,plan_hash
import test_live_teacher as fixtures


class PublicVerification(unittest.IsolatedAsyncioTestCase):
    async def test_public_verification_scope_signature_rotation_and_revocation(self):
        # SHA512 is a deliberate fake verifier, NOT an Ed25519 test.
        context={'ready':True,'epoch':1,'policy_hash':'a'*64,'revoked':[],'lease_expires_at':1060}
        keys={'fixture':b'P'*32}
        plan={'session':'fixture-session','expires_at':1060,'target':fixtures.fixture_target().__dict__,'argv':ARGV}
        payload={'kind':'approval','key_id':'fixture','epoch':1,'policy_hash':'a'*64,'session':'fixture-session',
                 'plan_digest':plan_hash(plan),'approval_id':'fixture-approval','not_before':1000,'expires_at':1060}
        def envelope(p):return {'payload':copy.deepcopy(p),'signature':hashlib.sha512(DOMAIN+canonical(p).encode()).hexdigest()}
        authority=PublicAuthority(AsyncMock(),lambda kind:keys,lambda:context,lambda:1000,
            verifier=lambda key,msg,sig:sig==hashlib.sha512(msg).digest(),revoke=AsyncMock(return_value=True))
        ticket=envelope(payload);self.assertTrue(authority.verify(ticket,plan))
        for change in ({'plan_digest':'f'*64},{'expires_at':999},{'epoch':True},{'session':'wrong'}):
            with self.assertRaises(PermissionError):authority.verify(envelope({**payload,**change}),plan)
        with self.assertRaises(PermissionError):authority.verify({**ticket,'signature':'0'*128},plan)
        context['revoked']=['fixture-approval']
        with self.assertRaises(PermissionError):authority.verify(ticket,plan)
        context['revoked']=[];keys.clear()
        with self.assertRaises(PermissionError):authority.verify(ticket,plan)
        keys['fixture']=b'P'*32
        body={'session':'fixture-session','plan_digest':plan_hash(plan),'termination_confirmed':True}
        receipt={**body,'receipt':envelope({'kind':'cancel','key_id':'fixture','epoch':1,'policy_hash':'a'*64,'body':body})}
        self.assertTrue(authority.verify_cancel(receipt,plan));receipt['session']='forged';self.assertFalse(authority.verify_cancel(receipt,plan))
        with self.assertRaises(PermissionError):authority.verify_result({'receipt':ticket},plan)
        async def consume(ticket,plan,nonce):
            body={'session':plan['session'],'plan_digest':plan_hash(plan),'approval_id':ticket['payload']['approval_id'],'nonce':nonce,'counter':1}
            return envelope({'kind':'admission','key_id':'fixture','epoch':1,'policy_hash':'a'*64,'body':body})
        authority.consume_provider=consume
        self.assertTrue(await authority.consume(ticket,plan))
        context['lease_expires_at']=999
        with self.assertRaises(PermissionError):authority.verify(ticket,plan)


class SSHProtocol(unittest.IsolatedAsyncioTestCase):
    async def test_pinned_fixed_protocol_no_shell_no_retry_and_host_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);key=root/'fixture_clone_key';known=root/'fixture_clone_hosts'
            key.write_bytes(b'TEST PLACEHOLDER NOT A PRIVATE KEY')
            blob=b'TEST PUBLIC KEY FIXTURE';pin='SHA256:'+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
            target=replace(fixtures.fixture_target(),fingerprint=pin)
            known.write_text(target.host+' ssh-ed25519 '+base64.b64encode(blob).decode()+'\n')
            class Input:
                def write(self,data):self.data=data
                async def drain(self):pass
                def close(self):pass
            class Process:
                returncode=0
                def __init__(self):
                    self.stdin=Input();self.stdout=asyncio.StreamReader();self.stderr=asyncio.StreamReader()
                    self.stdout.feed_data(b'{"fixture":true}');self.stdout.feed_eof();self.stderr.feed_eof()
                async def wait(self):return self.returncode
                def kill(self):self.returncode=-9
            spawn=AsyncMock(side_effect=lambda *a,**kw:Process())
            transport=PinnedWhoamiSSH(enabled=True,target=target,key_file=str(key),known_hosts=str(known),ready=lambda t:True,spawn=spawn)
            args=transport.arguments();self.assertEqual(args[-1],PROTOCOL);self.assertNotIn('/usr/bin/whoami',args)
            self.assertIn('StrictHostKeyChecking=yes',args);self.assertIn('ConnectionAttempts=1',args);self.assertIn('IdentityAgent=none',args)
            plan={'target':target.__dict__,'argv':ARGV,'protocol':PROTOCOL,'session':'fixture-session'}
            self.assertEqual(await transport.execute(plan,{'TEST':'NOT REAL AUTHORITY'}),{'fixture':True})
            self.assertEqual(spawn.await_count,1);self.assertNotIn('shell',spawn.call_args.kwargs)
            transport.target=replace(target,fingerprint='SHA256:'+'A'*43)
            with self.assertRaises(PermissionError):transport.arguments()
            transport.enabled=False
            with self.assertRaises(PermissionError):transport.arguments()
            self.assertEqual(spawn.await_count,1)

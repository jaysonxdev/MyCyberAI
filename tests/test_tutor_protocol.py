"""Full fake controller -> authenticated wire -> broker -> fake executor tests."""
import asyncio
import copy
import json
import unittest
from unittest.mock import patch
from mycyberai.tutor.protocol import decode,task_descriptor,validate_task,LIMITS
from mycyberai.tutor.protocol_authority import TutorAuthority,verify_approval,seal
from mycyberai.tutor.channel import MemoryWire,Channel,StreamWire
from mycyberai.tutor.broker import BrokerJournal,TutorBroker
from mycyberai.tutor.remote_executor import RemoteTutorExecutor
from mycyberai.live_teacher_duplex import validate_request as whoami_request
from tests.tutor_protocol_fixtures import Harness,Backend,Keys
from mycyberai.tutor.contracts import canonical

class WireTests(unittest.TestCase):
    def test_frame_signer_cannot_be_an_approval_or_foreign_role_signing_oracle(self):
        from mycyberai.tutor.protocol_crypto import TutorFrameSigner
        from mycyberai.tutor.protocol import FRAME_DOMAIN,APPROVAL_DOMAIN
        from unittest.mock import Mock
        private=Mock(return_value=b'x'*64)
        signer=TutorFrameSigner('host',private,lambda p:False,enabled=True)
        body={'wire':'mycyberai-tutor-channel-v1','role':'host','seq':0,'binding':{},'kind':'heartbeat','body':{}}
        for raw in [APPROVAL_DOMAIN+b'{}',b'MyCyberAI-live-whoami-v1\0{}',FRAME_DOMAIN+canonical(body).encode()]:
            with self.assertRaises(PermissionError):signer.sign(raw)
        self.assertFalse(private.called)
    def test_native_crypto_is_disabled_and_has_no_install_fallback(self):
        from mycyberai.tutor.protocol_crypto import TutorEd25519Verifier,TutorFrameSigner
        with patch('importlib.metadata.version') as version:
            with self.assertRaises(PermissionError):TutorEd25519Verifier(b'x'*32)
            self.assertFalse(version.called)
        import importlib.metadata
        with patch('importlib.metadata.version',side_effect=importlib.metadata.PackageNotFoundError('cryptography')):
            with self.assertRaisesRegex(PermissionError,'unavailable'):TutorEd25519Verifier(b'x'*32,enabled=True)
        with self.assertRaises(PermissionError):TutorFrameSigner('host',lambda m:b'x'*64,lambda p:True)
    def test_strict_decode_and_old_channel_rejects_new_protocol(self):
        for raw in [b'{"x":1,"x":2}',b'{"x":NaN}',b'x'*32769]:
            with self.assertRaises(ValueError):decode(raw)
        with self.assertRaises(PermissionError):whoami_request({'protocol':'mycyberai-tutor-operations-v1','operation':'get','plan':{},'ticket':{}})
    def test_disabled_authority_and_broker_state_guard(self):
        a=TutorAuthority(lambda b:b,lambda *a:True,lambda r:r)
        with self.assertRaises(PermissionError):a.consent_window({},consent=True)
        with patch('sqlite3.connect') as db:
            with self.assertRaises(PermissionError):BrokerJournal('unavailable')
            self.assertFalse(db.called)

class IntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):self.h=await Harness().start()
    async def asyncTearDown(self):await self.h.close()
    async def test_complete_loop_followup_verified_artifact_and_consent_bindings(self):
        h=self.h;t=h.tutor
        self.assertEqual(h.window['body']['window_seconds'],125)
        self.assertEqual(h.task['limits'],LIMITS)
        for _ in range(2):
            p,r=await h.operation()
            self.assertEqual(p['request_id'],r['id']);self.assertTrue(r['validated_completion'])
            self.assertEqual(p['executor_identity'],h.identity)
        await t.propose('Explain retained HTTP status')
        self.assertEqual(t.state,'COMPLETE');self.assertEqual(t.cleanup_outcome,'CONFIRMED')
        self.assertFalse(h.backend.running);self.assertTrue(h.remote.artifacts)
        for ident,raw in h.remote.artifacts.items():self.assertEqual(len(raw),h.remote.artifact_metadata[ident]['bytes'])
        before=len(h.backend.operations);answer=await t.follow_up('Which status?')
        self.assertEqual(answer['observations'][0]['observed'],200);self.assertEqual(before,len(h.backend.operations))
        self.assertEqual(h.journal.status(t.session)['state'],'CLEANED')
    async def test_stale_approval_never_launches(self):
        h=self.h;p=await h.tutor.propose('Goal');token=await h.tutor.approve(p['digest']);h.now[0]+=31
        with self.assertRaises(PermissionError):await h.tutor.execute(token)
        self.assertEqual(h.backend.operations,[])
    async def test_task_expiry_grace_cannot_mint_an_already_expired_operation(self):
        h=self.h;p=await h.tutor.propose('Goal');h.now[0]=h.task['deadline']+1
        with patch.object(h.authority,'_sign',wraps=h.authority._sign) as sign:
            with self.assertRaises(PermissionError):h.authority.approve(h.task,h.window,p,consent=True)
            self.assertFalse(sign.called)
    async def test_future_or_changed_task_cannot_mint_window_consent(self):
        h=self.h
        from mycyberai.tutor.contracts import digest
        for future in (True,False):
            task=copy.deepcopy(h.task)
            if future:
                task['created_at']=h.clock()+1;task['deadline']=task['created_at']+120
                task['task_digest']=digest({k:v for k,v in task.items() if k!='task_digest'})
            else:task['task_digest']='0'*64
            with patch.object(h.authority,'_sign',wraps=h.authority._sign) as sign:
                with self.assertRaises(PermissionError):h.authority.consent_window(task,consent=True)
                self.assertFalse(sign.called)
    async def test_expired_consent_denies_operations_but_allows_authenticated_cleanup(self):
        h=self.h;await h.operation();h.now[0]=h.window['body']['expires_at']+1
        with self.assertRaises(PermissionError):h.remote.resolve_preview({'version':1,'capability':'http_fixture','operation':'inspect','parameters':{'target_id':'owned-http'}})
        self.assertTrue(await h.remote.cleanup(h.tutor.session))
        self.assertFalse(h.backend.running);self.assertEqual(h.journal.status(h.tutor.session)['state'],'CLEANED')
    async def test_loss_of_execution_readiness_does_not_block_owned_cleanup(self):
        h=self.h;await h.operation();h.remote.enabled=False;h.broker.enabled=False
        with self.assertRaises(PermissionError):h.remote.resolve_preview({'version':1,'capability':'http_fixture','operation':'inspect','parameters':{'target_id':'owned-http'}})
        self.assertTrue(await h.remote.cleanup(h.tutor.session));self.assertFalse(h.backend.running)
    async def test_window_consent_is_explicit_and_separate_from_command_approval(self):
        h=self.h
        with self.assertRaises(PermissionError):h.authority.consent_window(h.task)
        p=await h.tutor.propose('Goal')
        with self.assertRaises(PermissionError):h.authority.approve(h.task,h.window,p)
        with self.assertRaises(PermissionError):await h.remote.connect(h.task,h.window)
        self.assertEqual(h.backend.operations,[])
    async def test_approval_binds_all_scope_fields(self):
        h=self.h;p=await h.tutor.propose('Goal');await h.tutor.approve(p['digest']);ticket=h.remote.approvals[p['request_id']]
        for key,value in [('digest','0'*64),('task_digest','0'*64),('session_id','changed'),('request_id','changed'),('operation_ordinal',2),('executor_identity',{})]:
            with self.subTest(key=key):
                bad=copy.deepcopy(p);bad[key]=value
                with self.assertRaises(PermissionError):verify_approval(ticket,h.approval.verify,h.task,h.window['body'],bad,h.clock())
        for key,value in [('output_limit_bytes',999999),('argv',['/bin/sh']),('privilege','root')]:
            bad=copy.deepcopy(p);bad[key]=value
            with self.assertRaises(PermissionError):h.remote.authorize(bad)
    async def test_changed_request_or_unsupported_operation_rejected_before_approval(self):
        h=self.h
        for request in [{'version':1,'capability':'sudo','operation':'run','parameters':{}},
                        {'version':1,'capability':'http_request','operation':'get','parameters':{'target_id':'foreign'}}]:
            with self.assertRaises(ValueError):h.remote.resolve_preview(request)
        self.assertEqual(h.backend.operations,[])
    async def test_duplicate_request_closes_and_cleans_without_relaunch(self):
        h=self.h;p=await h.tutor.propose('Goal');token=await h.tutor.approve(p['digest']);ticket=copy.deepcopy(h.remote.approvals[p['request_id']])
        await h.tutor.execute(token)
        packet={'version':1,'session_id':h.tutor.session,'operation_id':p['request_id'],'request':p['request'],
                'resolved_preview':p,'preview_digest':p['digest'],'task_digest':h.task['task_digest'],'approval':ticket}
        await h.host_channel.send('propose_operation',packet)
        await asyncio.wait_for(h.server,6)
        self.assertEqual(h.backend.operations,[('http_fixture','start')]);self.assertFalse(h.backend.running)
        self.assertEqual(len(h.journal.status(h.tutor.session)['operations']),1)
    async def test_malformed_or_wrong_purpose_frame_causes_cleanup(self):
        h=self.h;await h.operation()
        await h.host_wire.send(b'{"payload":{},"payload":{}}\n')
        await asyncio.wait_for(h.server,6)
        self.assertFalse(h.backend.running);self.assertEqual(h.journal.status(h.tutor.session)['state'],'CLEANED')
    async def test_session_budget_or_identity_changed_is_rejected(self):
        h=self.h
        for key,value in [('limits',{**LIMITS,'operations':7}),('executor_identity',{**h.identity,'uid':0}),('deadline',h.task['deadline']+1)]:
            changed=copy.deepcopy(h.task);changed[key]=value
            with self.assertRaises((ValueError,PermissionError)):validate_task(changed,h.backend.lab,h.identity,h.clock())
    async def test_disconnect_is_not_host_cleanup_acceptance(self):
        h=self.h;await h.operation();await h.remote.close();await asyncio.wait_for(h.server,6)
        self.assertFalse(h.backend.running);self.assertFalse(await h.remote.cleanup(h.tutor.session))
        self.assertEqual(h.journal.status(h.tutor.session)['state'],'CLEANED')
    async def test_window_or_task_expiry_never_renews_from_heartbeat(self):
        h=self.h;p=await h.tutor.propose('Goal');token=await h.tutor.approve(p['digest']);h.now[0]+=126
        with self.assertRaises(PermissionError):await h.tutor.execute(token)
        self.assertEqual(h.backend.operations,[])
    async def test_wall_clock_rollback_does_not_extend_monotonic_session(self):
        h=self.h;h.now[0]-=10;h.broker.monotonic_deadline=h.broker.monotonic()-1
        with self.assertRaises(PermissionError):h.broker.valid()
    async def test_stale_signed_sequence_causes_cleanup(self):
        h=self.h;await h.operation()
        payload={'wire':'mycyberai-tutor-channel-v1','role':'host','seq':0,'binding':h.host_channel.binding,'kind':'heartbeat','body':{}}
        from mycyberai.tutor.protocol import FRAME_DOMAIN
        raw=(canonical({'payload':payload,'signature':h.host.sign(FRAME_DOMAIN+canonical(payload).encode()).hex()})+'\n').encode()
        await h.host_wire.send(raw);await asyncio.wait_for(h.server,6)
        self.assertFalse(h.backend.running)
    async def test_native_registration_cannot_be_enabled_by_default(self):
        h=self.h
        a=RemoteTutorExecutor(h.host_channel,h.authority,h.backend.lab,h.identity)
        with self.assertRaisesRegex(PermissionError,'disabled'):a.ready()
        wire=StreamWire(None,None);channel=Channel(wire,h.host.sign,h.guest.verify,'host')
        a=RemoteTutorExecutor(channel,h.authority,h.backend.lab,h.identity,enabled=True)
        with self.assertRaisesRegex(PermissionError,'WFP/service-token'):a.ready()

class FailurePathTests(unittest.IsolatedAsyncioTestCase):
    async def test_unjoined_operation_producer_cannot_confirm_cleanup(self):
        h=await Harness().start();release=asyncio.Event();futures=[]
        async def stubborn():
            while not release.is_set():
                try:await release.wait()
                except asyncio.CancelledError:pass
        task=asyncio.create_task(stubborn());h.broker.operation=task;await asyncio.sleep(0)
        original=asyncio.wait_for
        async def deadline_double(awaitable,timeout):
            if timeout==1:
                futures.append(awaitable);awaitable.cancel();raise asyncio.TimeoutError('Owned producer did not join')
            return await original(awaitable,timeout)
        try:
            with patch('asyncio.wait_for',side_effect=deadline_double):receipt=await h.broker.cleanup()
            self.assertFalse(receipt['confirmed']);self.assertEqual(h.journal.status(h.tutor.session)['state'],'UNCONFIRMED')
        finally:
            release.set();await asyncio.gather(task,*futures,return_exceptions=True);await h.close()
    async def test_missing_carrier_close_proof_never_confirms_cleanup(self):
        class SlowClose(MemoryWire):
            async def close(self):await asyncio.Event().wait()
        a,b=SlowClose(),MemoryWire();a.peer=b;b.peer=a
        h=await Harness(wire_pair=(a,b)).start()
        try:
            await h.operation();await h.tutor.cancel()
            self.assertEqual(h.tutor.state,'CLEANUP_UNCONFIRMED')
            self.assertFalse(h.backend.running);self.assertFalse(h.host_channel.transport_closed)
        finally:await h.close()
    async def test_peer_idle_deadline_stops_fixture_without_model_help(self):
        h=await Harness().start()
        try:
            await h.operation()
            h.guest_channel.idle_seconds=.03
            await h.host_channel.send('heartbeat',{})
            original=h.host_wire.send
            async def drop_heartbeats(raw):
                if json.loads(raw)['payload']['kind']=='heartbeat':return
                await original(raw)
            h.host_wire.send=drop_heartbeats
            await asyncio.wait_for(h.server,2)
            self.assertFalse(h.backend.running);self.assertEqual(h.journal.status(h.tutor.session)['state'],'CLEANED')
        finally:await h.close()
    async def test_cross_session_nonce_wrong_role_and_signature_tampering(self):
        from mycyberai.tutor.protocol import FRAME_DOMAIN
        for fault in ('nonce','role','signature'):
            h=await Harness().start()
            try:
                await h.operation()
                p={'wire':'mycyberai-tutor-channel-v1','role':'host','seq':h.host_channel.sent,'binding':copy.deepcopy(h.host_channel.binding),'kind':'heartbeat','body':{}}
                if fault=='nonce':p['binding']['guest_nonce']='0'*64
                if fault=='role':p['role']='guest'
                signature=h.host.sign(FRAME_DOMAIN+canonical(p).encode()).hex() if fault!='signature' else '0'*128
                await h.host_wire.send((canonical({'payload':p,'signature':signature})+'\n').encode())
                await asyncio.wait_for(h.server,6);self.assertFalse(h.backend.running)
            finally:await h.close()
    async def test_six_operations_and_no_seventh_approval(self):
        from uuid import uuid4
        from mycyberai.tutor.protocol import bound_preview
        h=await Harness().start()
        try:
            request={'version':1,'capability':'http_fixture','operation':'inspect','parameters':{'target_id':'owned-http'}}
            for ordinal in range(1,7):
                ident=str(uuid4());p=bound_preview(h.remote.local_preview(request),h.task,h.window['body']['id'],ident,ordinal)
                h.remote.authorize(p)
                events=[e async for e in h.remote.execute(h.tutor.session,ident,p)]
                self.assertEqual(events[-1]['type'],'completed')
            p=h.remote.resolve_preview(request);p.pop('digest');p.update(session_id=h.tutor.session,request_id=str(uuid4()))
            from mycyberai.tutor.contracts import digest
            p['digest']=digest(p)
            with self.assertRaises(PermissionError):h.remote.authorize(p)
            self.assertEqual(len(h.backend.operations),6);self.assertTrue(await h.remote.cleanup(h.tutor.session))
        finally:await h.close()
    async def test_durable_audit_failure_or_corruption_prevents_launch(self):
        for fault in ('disk','corrupt'):
            h=await Harness().start()
            try:
                if fault=='corrupt':
                    with h.journal.db() as db:db.execute("UPDATE audit SET body='{}' WHERE seq=1")
                    with self.assertRaises((EOFError,RuntimeError)):await h.operation()
                else:
                    with patch.object(h.journal,'_audit',side_effect=OSError('Disk failure double')):
                        with self.assertRaises((EOFError,RuntimeError)):await h.operation()
                self.assertEqual(h.backend.operations,[])
                self.assertEqual(len(h.journal.status(h.tutor.session)['operations']),0)
            finally:await h.close()
    async def test_cancellation_during_active_operation_has_signed_cleanup(self):
        class Stalled(Backend):
            def __init__(self):super().__init__();self.entered=asyncio.Event()
            async def execute(self,s,ident,p):
                if p['request']['capability']=='http_request':
                    self.operations.append(('http_request','get'));self.entered.set()
                    yield {'version':1,'request_id':ident,'sequence':0,'type':'started','at':0.,'evidence_kind':'test_fixture',
                           'data':{'process_handle':'fake-stalled','preview_digest':p['digest']}}
                    await asyncio.Event().wait()
                else:
                    async for e in super().execute(s,ident,p):yield e
        h=await Harness(Stalled()).start()
        try:
            await h.operation();p=await h.tutor.propose('Goal');token=await h.tutor.approve(p['digest'])
            running=asyncio.create_task(h.tutor.execute(token));await asyncio.wait_for(h.backend.entered.wait(),2)
            await asyncio.wait_for(h.tutor.cancel(),6);await asyncio.gather(running,return_exceptions=True)
            self.assertEqual(h.tutor.state,'CANCELLED');self.assertEqual(h.tutor.cleanup_outcome,'CONFIRMED');self.assertFalse(h.backend.running)
        finally:await h.close()
    async def test_uncertain_cleanup_blocks_next_session(self):
        class Uncertain(Backend):
            async def cleanup(self,s):await super().cleanup(s);return False
        h=await Harness(Uncertain()).start()
        try:
            await h.operation();await h.tutor.cancel()
            self.assertEqual(h.tutor.state,'CLEANUP_UNCONFIRMED');self.assertEqual(h.journal.status(h.tutor.session)['state'],'UNCONFIRMED')
            from uuid import uuid4
            task=task_descriptor(str(uuid4()),h.backend.lab,h.identity,('http_request',),h.clock())
            window=h.authority.consent_window(task,consent=True)
            with self.assertRaises(PermissionError):h.journal.open(task,window['body'],'execute')
        finally:await h.close()
    async def test_interrupted_after_exit_before_receipt_cannot_complete(self):
        class DropResult(MemoryWire):
            async def send(self,raw):
                if json.loads(raw)['payload']['kind']=='operation_result':await self.close();raise EOFError('Injected receipt loss')
                await super().send(raw)
        a,b=MemoryWire(),DropResult();a.peer=b;b.peer=a
        h=await Harness(wire_pair=(a,b)).start()
        try:
            with self.assertRaises((EOFError,RuntimeError)):await h.operation()
            self.assertEqual(h.tutor.state,'CLEANUP_UNCONFIRMED');self.assertFalse(h.tutor.evidence[0].get('validated_completion',False))
            await asyncio.wait_for(h.server,6);self.assertFalse(h.backend.running)
        finally:await h.close()
    async def test_output_overflow_and_artifact_corruption_fail_closed(self):
        for corruption in ('text','artifact'):
            class Bad(Backend):
                async def execute(self,*args):
                    async for e in super().execute(*args):
                        if corruption=='text' and e['type']=='stdout':e['data']['text']='x'*65537
                        if corruption=='artifact' and e['type']=='artifact':self.artifacts[e['data']['id']]=b'changed'
                        yield e
            h=await Harness(Bad()).start()
            try:
                if corruption=='artifact':await h.operation()
                with self.assertRaises((EOFError,RuntimeError,ValueError)):
                    await h.operation()
                self.assertNotEqual(h.tutor.state,'COMPLETE');await asyncio.wait_for(h.server,6);self.assertFalse(h.backend.running)
            finally:await h.close()
    async def test_fresh_reconciliation_reports_cleanup_without_replay(self):
        h=await Harness().start()
        try:
            await h.operation();await h.remote.close();await asyncio.wait_for(h.server,6)
            old_ops=list(h.backend.operations);h.now[0]+=200
            a,b=MemoryWire.pair();host=Channel(a,h.host.sign,h.guest.verify,'host');guest=Channel(b,h.guest.sign,h.host.verify,'guest')
            remote=RemoteTutorExecutor(host,h.authority,h.backend.lab,h.identity,enabled=True,allow_test_transport=True,clock=h.clock)
            broker=TutorBroker(h.backend,h.backend.lab,h.identity,h.journal,h.approval.verify,enabled=True,allow_test_executor=True,clock=h.clock)
            server=asyncio.create_task(broker.serve(guest))
            window=h.authority.consent_window(h.task,consent=True,mode='reconcile')
            try:
                await remote.connect(h.task,window,mode='reconcile');receipt=await remote.reconcile()
                self.assertEqual(receipt['state'],'CLEANED');self.assertEqual(old_ops,h.backend.operations)
                with self.assertRaises(PermissionError):remote.resolve_preview({'version':1,'capability':'http_fixture','operation':'start','parameters':{'target_id':'owned-http'}})
                await host.send('propose_operation',{})
                await asyncio.wait_for(server,6);self.assertEqual(old_ops,h.backend.operations)
            finally:await remote.close();await asyncio.wait_for(server,6)
        finally:await h.close()
    async def test_restart_quarantines_admitted_operation_without_launch(self):
        h=Harness()
        try:
            h.journal.open(h.task,h.window['body'],'execute')
            from uuid import uuid4
            from mycyberai.tutor.protocol import bound_preview
            req={'version':1,'capability':'http_fixture','operation':'start','parameters':{'target_id':'owned-http'}}
            p=bound_preview(h.remote.local_preview(req),h.task,h.window['body']['id'],str(uuid4()),1)
            approval=h.authority.approve(h.task,h.window,p,consent=True)
            h.journal.admit(h.task['session_id'],p,approval['body'])
            recovered=BrokerJournal(h.path,test_mode=True)
            self.assertEqual(recovered.status(h.task['session_id'])['state'],'UNCONFIRMED')
            self.assertEqual(h.backend.operations,[])
            with self.assertRaises(PermissionError):recovered.open(h.task,h.window['body'],'execute')
        finally:await h.close()

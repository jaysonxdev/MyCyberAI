"""Protected-role RPC doubles, not native root IPC or peer-credential acceptance."""
import asyncio
import copy
import unittest
from mycyberai.tutor.journal_service import ProtectedJournalService,ProtectedJournalClient
from tests.tutor_protocol_fixtures import Harness

class ProtectedRoleTests(unittest.IsolatedAsyncioTestCase):
    async def test_expired_execution_consent_does_not_revoke_owned_cleanup(self):
        h=Harness()
        root=ProtectedJournalService(h.journal,h.backend.lab,h.identity,h.approval.verify,h.backend.resolve_preview,
                                    enabled=True,caller_guard=lambda:True,cleanup_guard=lambda task:not h.backend.running,clock=h.clock)
        h.broker.journal=ProtectedJournalClient(root.dispatch,enabled=True,test_mode=True)
        try:
            await h.start();await h.operation();h.now[0]=h.window['body']['expires_at']+1
            self.assertTrue(await h.remote.cleanup(h.tutor.session));self.assertFalse(h.backend.running)
            self.assertEqual(h.journal.status(h.tutor.session)['state'],'CLEANED')
        finally:await h.close()
    async def test_missing_negative_or_unawaited_admission_acknowledgement_fails_closed(self):
        for response in (None,{'admitted':False},{'admitted':1}):
            client=ProtectedJournalClient(lambda request:response,enabled=True,test_mode=True);client.session='s'
            with self.assertRaises((ValueError,PermissionError)):client.admit('s',{}, {},approval_ticket={})
        async def async_rpc(message):return {'admitted':True}
        client=ProtectedJournalClient(async_rpc,enabled=True,test_mode=True);client.session='s'
        with self.assertRaises(PermissionError):client.admit('s',{}, {},approval_ticket={})
    async def test_full_controller_path_with_independent_journal_approval_verification(self):
        h=Harness()
        root=ProtectedJournalService(h.journal,h.backend.lab,h.identity,h.approval.verify,h.backend.resolve_preview,
                                    enabled=True,caller_guard=lambda:True,cleanup_guard=lambda task:not h.backend.running,clock=h.clock)
        h.broker.journal=ProtectedJournalClient(root.dispatch,enabled=True,test_mode=True)
        try:
            await h.start()
            for _ in range(2):await h.operation()
            await h.tutor.propose('Explain')
            self.assertEqual(h.tutor.state,'COMPLETE');self.assertEqual(h.tutor.cleanup_outcome,'CONFIRMED')
            self.assertEqual(h.journal.status(h.tutor.session)['state'],'CLEANED')
        finally:await h.close()
    async def test_peer_guard_and_unsigned_approval_cannot_admit(self):
        h=Harness()
        try:
            root=ProtectedJournalService(h.journal,h.backend.lab,h.identity,h.approval.verify,h.backend.resolve_preview,enabled=True,clock=h.clock)
            message={'version':1,'kind':'open','body':{'task':h.task,'window':h.window,'mode':'execute'}}
            with self.assertRaises(PermissionError):root.dispatch(message)
            root.caller_guard=lambda:True;root.dispatch(message)
            from mycyberai.tutor.protocol import bound_preview
            from uuid import uuid4
            r={'version':1,'capability':'http_fixture','operation':'start','parameters':{'target_id':'owned-http'}}
            p=bound_preview(h.backend.resolve_preview(r),h.task,h.window['body']['id'],str(uuid4()),1)
            with self.assertRaises(ValueError):root.dispatch({'version':1,'kind':'admit','body':{'session':h.tutor.session,'preview':p,'approval':None}})
            self.assertEqual(h.journal.status(h.tutor.session)['operations'],[])
            with self.assertRaises(PermissionError):root.dispatch({'version':1,'kind':'sql','body':{'session':h.tutor.session,'query':'DELETE'}})
        finally:await h.close()
    async def test_independent_cleanup_guard_cannot_be_overridden_by_broker_boolean(self):
        h=Harness()
        root=ProtectedJournalService(h.journal,h.backend.lab,h.identity,h.approval.verify,h.backend.resolve_preview,
                                    enabled=True,caller_guard=lambda:True,cleanup_guard=lambda task:False,clock=h.clock)
        h.broker.journal=ProtectedJournalClient(root.dispatch,enabled=True,test_mode=True)
        try:
            await h.start();await h.operation();await h.tutor.cancel()
            self.assertEqual(h.tutor.state,'CLEANUP_UNCONFIRMED');self.assertEqual(h.journal.status(h.tutor.session)['state'],'UNCONFIRMED')
        finally:await h.close()

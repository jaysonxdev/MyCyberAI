import unittest
from mycyberai.tutor.profile_ownership_model import Lifecycle

def loaded():
    m=Lifecycle(42,'boot')
    m.event('load_intent',exact_fixture=True,fresh_profile=True,owner_ready=True,observer_ready=True,journal_saved=True)
    return m.event('load_returned',owner_start=42,boot='boot',genuine_return=True)

class Ownership(unittest.TestCase):
    def test_worker_crash_can_release_with_live_broker(self):
        m=loaded().event('worker_started',lease_inherited=False,job_assigned_before_resume=True)
        m.event('worker_gone',exit_verified=True,job_empty=True)
        m.event('unload_returned',success=True,owner_start=42,boot='boot')
        m.event('verify_release',hive_absent=True,profile_not_loaded=True,owned_registry_closed=True,observer_saved=True)
        m.event('close_token',success=True);self.assertTrue(m.accepted)
    def test_lease_and_token_retained_after_unload_failure(self):
        m=loaded().event('worker_gone',exit_verified=True,job_empty=True)
        m.event('unload_returned',success=False,owner_start=42,boot='boot')
        self.assertTrue(m.lease and m.token);self.assertFalse(m.accepted)
        with self.assertRaises(PermissionError):m.event('close_token',success=True)
        with self.assertRaises(PermissionError):m.event('unload_returned',success=True,owner_start=42,boot='boot')
    def test_owner_loss_restart_and_handle_loss_not_recoverable(self):
        for failure in ('owner_crash','handle_loss','restart'):
            m=loaded().event(failure)
            with self.subTest(failure=failure):
                self.assertFalse(m.accepted)
                with self.assertRaises(PermissionError):m.event('load_returned',owner_start=42,boot='boot',genuine_return=True)
    def test_all_failure_windows_stop_acceptance(self):
        for failure in ('owner_crash','observer_crash','deadline','restart','handle_loss'):
            for stage in ('NEW','INTENT','LOADED'):
                m=Lifecycle(42,'boot')
                if stage!='NEW':m.event('load_intent',exact_fixture=True,fresh_profile=True,owner_ready=True,observer_ready=True,journal_saved=True)
                if stage=='LOADED':m.event('load_returned',owner_start=42,boot='boot',genuine_return=True)
                m.event(failure);self.assertFalse(m.accepted)
    def test_worker_never_gets_lease(self):
        with self.assertRaises(PermissionError):loaded().event('worker_started',lease_inherited=True,job_assigned_before_resume=True)
    def test_unload_requires_all_exit_proofs_and_same_owner(self):
        for p in ({'exit_verified':False,'job_empty':True},{'exit_verified':True,'job_empty':False}):
            m=loaded().event('worker_gone',**p)
            with self.assertRaises(PermissionError):m.event('unload_returned',success=True,owner_start=42,boot='boot')
        m=loaded().event('worker_gone',exit_verified=True,job_empty=True)
        with self.assertRaises(PermissionError):m.event('unload_returned',success=True,owner_start=99,boot='boot')

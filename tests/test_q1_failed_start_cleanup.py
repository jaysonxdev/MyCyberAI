"""Offline failure injection only; no Windows service/profile/native mutation."""
import unittest
from types import SimpleNamespace as NS
from unittest.mock import Mock,patch
from mycyberai.tutor.q1_watchdog import cleanup_enrolled_worker
from mycyberai.tutor.q1_active import WindowsPlatform
from mycyberai.tutor.q1_lifecycle import Qualification
from mycyberai.tutor.host_custody_enrollment import ACCOUNT_SID,CODE_ROOT


class CleanupTests(unittest.TestCase):
    def test_each_cleanup_error_cannot_skip_later_attempts(self):
        for failed in ('revoke','terminate','wait','query','release','absence','close'):
            with self.subTest(failed=failed):
                calls=[]
                def call(label,value=None):
                    calls.append(label)
                    if label==failed:raise OSError('SECRET_NOT_RETAINED')
                    return value
                n=NS(wait=lambda *a:call('wait',True))
                event=NS(set=lambda:call('revoke'))
                job=NS(terminate=lambda:call('terminate'),active=lambda:call('query',0))
                profile=NS(close_after_service_exit=lambda:call('release'))
                service=NS(close=lambda:call('close'));result={}
                self.assertFalse(cleanup_enrolled_worker(n,event,job,8,profile,service,result,lambda:call('absence',True)))
                self.assertIn('close',calls);self.assertIn('absence',calls)
                if failed=='wait':self.assertNotIn('release',calls)
                else:self.assertIn('release',calls)
                self.assertNotIn('SECRET',str(result))

    def test_unconfirmed_exit_never_releases_profile(self):
        profile=NS(close_after_service_exit=Mock())
        result={}
        cleanup_enrolled_worker(NS(wait=lambda *a:False),NS(set=lambda:None),
            NS(terminate=lambda:None,active=lambda:0),8,profile,NS(close=lambda:None),result,lambda:False)
        profile.close_after_service_exit.assert_not_called()
        self.assertFalse(result['workers_exited']);self.assertFalse(result['profile_unloaded'])

    def test_no_profile_owner_does_not_reconstruct_lease(self):
        result={}
        self.assertTrue(cleanup_enrolled_worker(NS(),NS(set=lambda:None),NS(terminate=lambda:None,active=lambda:0),
            None,None,NS(close=lambda:None),result,lambda:False))
        self.assertFalse(result['workers_exited']);self.assertFalse(result['profile_unloaded'])


class StartupAttributionTests(unittest.TestCase):
    def test_successful_start_never_opens_target_token_for_security_write(self):
        p=object.__new__(WindowsPlatform);p.check_admission=lambda:True;p.before_flags=2
        p.ctx={'expires_tick':60000};p.closures=[None]*3
        p.service=NS(start_type=lambda _:None,start=lambda:None,status=lambda:{'state':4,'pid':42})
        p.n=NS(tick=lambda:1,process=lambda *a:7,observe=lambda _:{'sid':ACCOUNT_SID,'elevated':False,'image':CODE_ROOT+'/authority/python.exe'},set_security=Mock(),token=Mock(side_effect=AssertionError('unnecessary cross-account token access')))
        p.worker=NS(handle=8,assign=lambda _:None);p.live=NS(enroll=lambda *a,**k:None)
        with patch('mycyberai.tutor.q1_active.account_flags',return_value=2),patch('mycyberai.tutor.q1_active.write_public'):
            p.start_candidate()
        p.n.token.assert_not_called();p.n.set_security.assert_called_once()

    def test_native_denial_is_labeled_without_changing_call_or_replaying(self):
        for failed in ('SERVICE_DEMAND','SERVICE_START','SERVICE_STATUS','PROCESS_OPEN','PROCESS_IDENTITY',
                       'JOB_ASSIGN','LIVE_ENROLL','PROCESS_SECURITY','CONTEXT_WRITE'):
            with self.subTest(failed=failed):
                calls=[]
                def call(label,value=None):
                    calls.append(label)
                    if label==failed:raise PermissionError('native denial double')
                    return value
                p=object.__new__(WindowsPlatform)
                p.check_admission=lambda:True;p.before_flags=2;p.account_changed=False;p.start_changed=False
                p.ctx={'expires_tick':60000};p.closures=[None]*3
                p.service=NS(start_type=lambda _:call('SERVICE_DEMAND'),start=lambda:call('SERVICE_START'),
                    status=lambda:call('SERVICE_STATUS',{'state':4,'pid':17}))
                p.n=NS(tick=lambda:1,process=lambda *a:call('PROCESS_OPEN',18),
                    observe=lambda _:call('PROCESS_IDENTITY',{'sid':ACCOUNT_SID,'elevated':False,'image':CODE_ROOT+'/authority/python.exe'}),
                    set_security=lambda h,*a:call('TOKEN_SECURITY' if h==19 else 'PROCESS_SECURITY'),
                    token=lambda *a:call('TOKEN_OPEN',19),close=Mock(return_value=True))
                p.worker=NS(handle=20,assign=lambda _:call('JOB_ASSIGN'))
                p.live=NS(enroll=lambda *a,**k:call('LIVE_ENROLL'))
                requested=[]
                def limited_token(process,rights):
                    requested.append(rights)
                    # Simulated token DACL permits the exact security mutation
                    # rights, but not unrelated duplication/assignment rights.
                    if rights & ~0x000C0000:raise PermissionError('excess token rights')
                    return call('TOKEN_OPEN',19)
                p.n.token=limited_token
                with patch('mycyberai.tutor.q1_active.account_flags',return_value=2),patch('mycyberai.tutor.q1_active.write_public',side_effect=lambda *a,**k:call('CONTEXT_WRITE')):
                    with self.assertRaises(PermissionError):p.start_candidate()
                self.assertEqual(p.startup_operation,failed)
                self.assertEqual(calls.count(failed),1)
                self.assertEqual(requested,[])
                p.n.close.assert_not_called()

    def test_report_retains_operation_and_still_cleans(self):
        from tests.test_active_q1 import FakePlatform
        FakePlatform.consumed=set()
        p=FakePlatform(stage='start');p.startup_operation='PROCESS_OPEN'
        result=Qualification(p,authorized=True).run()
        self.assertEqual(result['failure']['operation'],'PROCESS_OPEN')
        self.assertEqual(p.calls.count('cleanup'),1)

    def test_untrusted_operation_is_not_added_to_report(self):
        from tests.test_active_q1 import FakePlatform
        FakePlatform.consumed=set()
        p=FakePlatform(stage='start');p.startup_operation='DO_NOT_LOG_SECRET'
        result=Qualification(p,authorized=True).run()
        self.assertNotIn('operation',result['failure'])


if __name__=='__main__':unittest.main()

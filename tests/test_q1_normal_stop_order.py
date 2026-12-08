"""Offline cleanup-order and exact-owned-service stop checks only."""
import unittest
from types import SimpleNamespace as NS
from unittest.mock import Mock,patch
from mycyberai.tutor.q1_lifecycle import DeadlineWatchdog
from mycyberai.tutor.q1_watchdog import cleanup_enrolled_worker,bounded_revocation_grace
from mycyberai.tutor.q1_service_control import CandidateService
from mycyberai.tutor.host_custody_enrollment import ACCOUNT_SID,CODE_ROOT


class Tests(unittest.TestCase):
    def test_grace_stops_when_parent_dies_mid_wait(self):
        clock=[0];alive=[True];waits=[]
        def wait(seconds):waits.append(seconds);clock[0]+=20;alive[0]=False;return False
        bounded_revocation_grace(NS(tick=lambda:clock[0],alive=lambda _:alive[0]),7,60000,NS(wait=wait))
        self.assertEqual(waits,[.02])

    def test_grace_never_waits_past_remaining_hard_deadline(self):
        clock=[59995];waits=[]
        def wait(seconds):waits.append(seconds);clock[0]+=int(seconds*1000);return False
        bounded_revocation_grace(NS(tick=lambda:clock[0],alive=lambda _:True),7,60000,NS(wait=wait))
        self.assertEqual(waits,[.005])
    def test_normal_stop_precedes_owned_job_fallback(self):
        calls=[];result={}
        cleanup_enrolled_worker(NS(wait=lambda *a:True),NS(set=lambda:calls.append('revoke')),
            NS(terminate=lambda:calls.append('terminate'),active=lambda:0),1,None,
            NS(close=lambda:calls.append('close')),result,lambda:True,
            before_terminate=lambda:calls.append('normal-stop'))
        self.assertEqual(calls,['revoke','normal-stop','terminate','close'])

    def test_failed_normal_stop_still_terminates_and_closes(self):
        calls=[];result={}
        def failed():raise PermissionError('private message')
        self.assertFalse(cleanup_enrolled_worker(NS(wait=lambda *a:True),NS(set=lambda:None),
            NS(terminate=lambda:calls.append('terminate'),active=lambda:0),1,None,
            NS(close=lambda:calls.append('close')),result,lambda:True,before_terminate=failed))
        self.assertEqual(calls,['terminate','close']);self.assertNotIn('private message',str(result))

    def test_hard_expiry_and_parent_loss_never_wait_for_grace(self):
        for dead,now in ((True,1),(False,60)):
            calls=[]
            w=DeadlineWatchdog(lambda:now,60,lambda:not dead,lambda:True,lambda:calls.append('revoke'),
                lambda:calls.append('terminate'),revocation_grace=lambda:calls.append('grace'))
            w.poll();self.assertEqual(calls,['revoke','terminate'])

    def test_revocation_grace_failure_still_terminates_once(self):
        calls=[]
        def fail():raise OSError()
        w=DeadlineWatchdog(lambda:1,60,lambda:True,lambda:True,lambda:calls.append('revoke'),
            lambda:calls.append('terminate'),revocation_grace=fail)
        with self.assertRaises(OSError):w.poll()
        w.poll();self.assertEqual(calls,['revoke','terminate'])

    def service(self):
        expected={'pid':42,'start_identity':55,'sid':ACCOUNT_SID,'elevated':False,
                  'image':CODE_ROOT+'/authority/python.exe'}
        s=object.__new__(CandidateService);s.handle=7
        s.n=NS(alive=lambda _:True,observe=lambda _:dict(expected),member=lambda *a:True,a=object())
        s.config=Mock();s.status=Mock(return_value={'pid':42,'state':4})
        return s,expected

    def test_changed_scm_pid_never_receives_stop(self):
        s,e=self.service();s.status.return_value={'pid':999,'state':4}
        with patch('mycyberai.tutor.q1_service_control.api') as api:
            with self.assertRaises(PermissionError):s.stop_owned(1,2,e)
            api.assert_not_called()

    def test_changed_identity_and_job_are_rejected_before_scm(self):
        for kind in ('identity','job'):
            s,e=self.service()
            if kind=='identity':s.n.observe=lambda _:dict(e,start_identity=56)
            else:s.n.member=lambda *a:False
            with self.assertRaises(PermissionError):s.stop_owned(1,2,e)
            s.status.assert_not_called()

    def test_owned_stop_uses_existing_service_handle(self):
        s,e=self.service();stop=Mock(return_value=True)
        with patch('mycyberai.tutor.q1_service_control.api',return_value=stop):s.stop_owned(1,2,e)
        self.assertEqual(stop.call_args.args[:2],(7,1))

    def test_exited_process_does_not_signal_replacement(self):
        s,e=self.service();s.n.alive=lambda _:False
        s.stop_owned(1,2,e);s.status.assert_not_called()


if __name__=='__main__':unittest.main()

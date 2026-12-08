"""Q1 lifecycle and API shims only; no service/account/profile/job operations."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from mycyberai.tutor.q1_lifecycle import Qualification,DeadlineWatchdog
from mycyberai.tutor.q1_native import LiveHandles
from mycyberai.tutor.q1_bootstrap import RemoteJobProof
from mycyberai.tutor.q1_service import Q1Boundary
from mycyberai.tutor.host_custody_enrollment import OPERATOR_SID,CODE_ROOT

RUN='11111111-1111-4111-8111-111111111111'

class FakePlatform:
    evidence_kind='FAKE_PLATFORM_NOT_NATIVE'
    consumed=set()
    def __init__(self,stage=None,key='new',cleanup_bad=False):
        self.stage=stage;self.key=key;self.calls=[];self.cleanup_bad=cleanup_bad;self.run_id=RUN
    def step(self,name):
        self.calls.append(name)
        if self.stage==name:raise PermissionError('injected '+name)
    def preflight(self):self.step('preflight')
    def consume_once(self):
        self.step('consume')
        if self.key in self.consumed:raise PermissionError('consumed; no replay')
        self.consumed.add(self.key)
    def arm_watchdog(self):self.step('watchdog')
    def start_candidate(self):self.step('start')
    def enroll_live(self):self.step('live')
    def check_admission(self):self.step('admit')
    def challenge_and_probe(self):self.step('challenge');return {'passed':True}
    def cleanup(self):
        self.calls.append('cleanup')
        return {k:not self.cleanup_bad for k in ('workers_exited','job_empty','profile_unloaded','account_disabled','service_disabled','handles_closed')}
    def record(self,r):self.result=r

class Tests(unittest.TestCase):
    def test_independent_restore_attempts_service_after_account_failure(self):
        from mycyberai.tutor.q1_watchdog import independent_restoration
        called=[]
        def denied():raise PermissionError('query denied')
        result=independent_restoration(denied,lambda:called.append('service') or True)
        self.assertEqual(called,['service']);self.assertFalse(result['account_disabled']);self.assertTrue(result['service_disabled'])
    def setUp(self):FakePlatform.consumed=set()
    def test_disabled_before_platform_creation(self):
        from mycyberai.tutor.q1_active import run_active
        with patch('mycyberai.tutor.q1_active.WindowsPlatform',side_effect=AssertionError('must not instantiate')):
            with self.assertRaises(PermissionError):run_active('unused','a'*64)
        with self.assertRaises(PermissionError):Qualification(FakePlatform())
    def test_complete_fake_not_native(self):
        p=FakePlatform();r=Qualification(p,authorized=True).run()
        self.assertTrue(r['passed']);self.assertEqual(r['evidence_kind'],'FAKE_PLATFORM_NOT_NATIVE')
        self.assertLess(p.calls.index('watchdog'),p.calls.index('start'));self.assertLess(p.calls.index('live'),p.calls.index('challenge'))
    def test_each_startup_failure_cleans_without_replay(self):
        for stage in ['preflight','consume','watchdog','start','live','admit','challenge']:
            with self.subTest(stage=stage):
                FakePlatform.consumed=set();p=FakePlatform(stage=stage);r=Qualification(p,authorized=True).run()
                self.assertFalse(r['passed']);self.assertEqual(p.calls.count('cleanup'),1)
                self.assertEqual(p.calls.count('challenge'),1 if stage=='challenge' else 0)
    def test_partial_provisioning_cannot_enable_or_start(self):
        p=FakePlatform(stage='preflight');Qualification(p,authorized=True).run()
        self.assertNotIn('start',p.calls);self.assertNotIn('consume',p.calls);self.assertNotIn('watchdog',p.calls)
    def test_restart_consumed_even_after_success_or_failure(self):
        first=FakePlatform(key='approved');self.assertTrue(Qualification(first,authorized=True).run()['passed'])
        second=FakePlatform(key='approved');self.assertFalse(Qualification(second,authorized=True).run()['passed'])
        self.assertNotIn('watchdog',second.calls);self.assertNotIn('start',second.calls)
    def test_uncertain_cleanup_never_pass(self):
        p=FakePlatform(cleanup_bad=True);r=Qualification(p,authorized=True).run()
        self.assertFalse(r['passed']);self.assertEqual(r['cleanup']['status'],'CLEANUP_UNCONFIRMED')
    def test_owner_loss_expiry_and_cancel_are_independent(self):
        for mode in ['loss','expiry','cancel']:
            events=[];w=DeadlineWatchdog(lambda:60 if mode=='expiry' else 1,60,lambda:mode!='loss',lambda:mode=='cancel',lambda:events.append('revoke'),lambda:events.append('owned-job-terminate'))
            self.assertIsNotNone(w.poll());self.assertEqual(events,['revoke','owned-job-terminate']);w.poll();self.assertEqual(len(events),2)
    def test_failed_revocation_still_terminates_owned_job(self):
        events=[]
        def fail():raise PermissionError('event failure')
        w=DeadlineWatchdog(lambda:60,60,lambda:True,lambda:False,fail,lambda:events.append('terminate'))
        with self.assertRaises(PermissionError):w.poll()
        self.assertEqual(events,['terminate'])
    def test_live_registry_native_observation_not_claims(self):
        value={'pid':123,'start_identity':55,'sid':OPERATOR_SID,'image':CODE_ROOT+r'\operator\python.exe','elevated':True}
        alive=[True];n=SimpleNamespace(observe=lambda h:dict(value),alive=lambda h:alive[0],member=lambda h,j:True,wait=lambda h,t:not alive[0])
        c=SimpleNamespace(sealed={'public':'a'*64},check=lambda:True);registry=LiveHandles(n)
        with self.assertRaises(PermissionError):registry.enroll('operator',1,2,c,sid=OPERATOR_SID.rsplit('-',1)[0]+'-1004',image=value['image'],elevated=True)
        observed=registry.enroll('operator',1,2,c,sid=OPERATOR_SID,image=value['image'],elevated=True);self.assertEqual(observed['pid'],123)
        value['start_identity']=56
        with self.assertRaises(PermissionError):registry.verify('operator')
        with self.assertRaises(PermissionError):registry.retire_exited('operator')
        alive[0]=False;registry.retire_exited('operator')
    def test_worker_owns_no_worker_job_handle(self):
        checked=[];view=SimpleNamespace(require_ready=lambda:True,last={'worker_job':'owned','service_pid':123,'service_start':55,'job_member':True,'authentication_id':'a'*16})
        n=SimpleNamespace(observe=lambda h:{'pid':123,'start_identity':55},token=lambda h:99,authentication_id=lambda h:'a'*16,close=lambda h:True,member=lambda h,j:checked.append(j) or True)
        self.assertTrue(RemoteJobProof(view,n,'owned').verify_current(1));self.assertEqual(checked,[None])
    def test_q1_private_factory_after_peer_and_single_reserved_attempt(self):
        calls=[];expected={'sid':OPERATOR_SID,'pid':123,'start_identity':55,'image':'closed','boot_id':RUN,'runtime_digest':'a'*64}
        b=Q1Boundary(RUN,lambda:True,lambda:True,{'operator':expected},lambda *a:calls.append('private') or {'passed':True})
        b.reader=lambda:{**expected,'role':'operator','elevated':True,'owned_launch':True,'sid':OPERATOR_SID.rsplit('-',1)[0]+'-1004'}
        req={'version':1,'method':'q1.challenge','parameters':{'run_id':RUN,'nonce':RUN}}
        with self.assertRaises(PermissionError):b.dispatch(req)
        self.assertFalse(calls)
        b.reader=lambda:{**expected,'role':'operator','elevated':True,'owned_launch':True}
        b.dispatch(req)
        with self.assertRaises(PermissionError):b.dispatch(req)
        self.assertEqual(calls,['private'])
    def test_cleanup_failure_does_not_skip_restoration_or_privilege_release(self):
        from mycyberai.tutor.q1_active import WindowsPlatform
        p=object.__new__(WindowsPlatform);calls=[]
        def fail():raise PermissionError('injected job API failure')
        p.n=SimpleNamespace(tick=lambda:1)
        p.process=None;p.worker=SimpleNamespace(terminate=fail,close=lambda:calls.append('job-close'))
        p.event=SimpleNamespace(set=lambda:calls.append('revoke'),close=lambda:calls.append('event-close'))
        p.watchdog=None;p.extra_processes=[];p.control=None;p.closures=[];p.ctx=None
        p.account_changed=True;p.before_flags=2;p.start_changed=True
        p.service=SimpleNamespace(start_type=lambda value:calls.append('service-disable'),config=lambda:{'start':4},status=lambda:{'state':1},close=lambda:calls.append('scm-close'))
        p.privileges=SimpleNamespace(__exit__=lambda *args:calls.append('privileges-restore'))
        with patch('mycyberai.tutor.q1_active.account_flags',return_value=2),patch('mycyberai.tutor.q1_active.profile_absent',return_value=True):
            result=p.cleanup()
        self.assertFalse(result['handles_closed']);self.assertIn('service-disable',calls)
        self.assertIn('privileges-restore',calls);self.assertIn('event-close',calls)
    @patch('pathlib.Path.is_symlink',return_value=False)
    @patch('pathlib.Path.is_junction',return_value=False)
    def test_public_denial_fixture_does_not_broaden_metadata_writers(self,*_):
        from pathlib import Path
        from mycyberai.tutor.q1_io import write_public
        from mycyberai.tutor.host_custody_enrollment import STATE_ROOT,ACCOUNT_SID
        captured=[]
        def stop(path,writers,**kwargs):captured.append(writers);raise RuntimeError('stop before native creation')
        n=SimpleNamespace(sec=SimpleNamespace(system_writers=lambda:{'SYSTEM'},acl=stop))
        with self.assertRaises(RuntimeError):write_public(n,Path(STATE_ROOT)/'authority'/('q1-access-fixture-'+RUN+'.json'),{'scope':'PUBLIC_Q1_DENIAL_FIXTURE','run_id':RUN})
        self.assertIn(ACCOUNT_SID,captured[-1])
        with self.assertRaises(RuntimeError):write_public(n,Path(STATE_ROOT)/'bootstrap/q1-live.json',{})
        self.assertNotIn(ACCOUNT_SID,captured[-1])
        with self.assertRaises(PermissionError):write_public(n,Path(STATE_ROOT)/'authority/anything.json',{'private':'forbidden'})

if __name__=='__main__':unittest.main()

import unittest
from mycyberai.tutor.wmi_design_decision import initialization_policy,timing_decision,freshness_decision,RPC_E_TOO_LATE

class Decision(unittest.TestCase):
    def test_preexisting_security_rejected_without_reinit(self):
        for hr in (0,1):
            r=initialization_policy(standalone=True,init_hr=hr,security_hr=RPC_E_TOO_LATE)
            self.assertFalse(r['proceed']);self.assertTrue(r['uninitialize_owed'])
    def test_hosted_and_failed_init(self):
        self.assertFalse(initialization_policy(standalone=False,init_hr=0,security_hr=0)['proceed'])
        self.assertFalse(initialization_policy(standalone=True,init_hr=0x80010106,security_hr=None)['uninitialize_owed'])
    def test_success_owes_cleanup(self):
        for hr in (0,1):self.assertTrue(initialization_policy(standalone=True,init_hr=hr,security_hr=0)['uninitialize_owed'])
    def test_targets_never_become_guarantees(self):
        for e,c in ((0,0),(3,5),(3.1,5.1)):
            r=timing_decision(e,c);self.assertFalse(r['hard_deadline_guaranteed']);self.assertFalse(r['native_implementation_go'])
    def test_130_does_not_prevent_pid_reuse(self):
        e=dict(pid=7,start_filetime=42,image='approved');b={**e,'alive':True}
        for age in (0,1,129,130,131):
            r=freshness_decision(e,b,b,age_seconds=age);self.assertFalse(r['limit_130_seconds_justified']);self.assertFalse(r['saved_evidence_authorizes_live_use'])
        r=freshness_decision(e,b,{**b,'start_filetime':43},age_seconds=0)
        self.assertFalse(r['snapshot_identity_consistent'])
    def test_invalid_timing_rejected(self):
        for t in (True,-1,float('nan'),float('inf')):
            with self.assertRaises(ValueError):timing_decision(t,0)
    def test_bool_hresult_and_missing_identity_rejected(self):
        for init,sec in ((True,0),(False,0),(0,False)):
            self.assertFalse(initialization_policy(standalone=True,init_hr=init,security_hr=sec)['proceed'])
        for e,b,a in (({},dict(alive=True),dict(alive=True)),(dict(pid=True,start_filetime=42,image='x'),dict(pid=True,start_filetime=42,image='x',alive=True),{})):
            self.assertFalse(freshness_decision(e,b,a,age_seconds=0)['snapshot_identity_consistent'])

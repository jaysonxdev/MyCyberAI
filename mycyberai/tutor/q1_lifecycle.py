"""Bounded Q1 orchestration. Native platform and offline double are distinct.
No activation unless explicitly authorized; one consumed attempt per manifest.
"""

STARTUP_OPERATIONS=frozenset({'ADMISSION','ACCOUNT_QUERY','ACCOUNT_ENABLE','SERVICE_DEMAND',
    'SERVICE_START','SERVICE_STATUS','PROCESS_OPEN','PROCESS_IDENTITY','JOB_ASSIGN',
    'LIVE_ENROLL','PROCESS_SECURITY','TOKEN_OPEN','TOKEN_SECURITY','TOKEN_CLOSE','CONTEXT_WRITE'})

class DeadlineWatchdog:
    """Runs in the independent owner process; never terminates by a bare PID.
    Failed revocation still attempts the owned job termination. Failure is not
    reported as successful cleanup.
    """
    def __init__(self,clock,expires,owner_alive,revoked,revoke,terminate,*,revocation_grace=None):
        self.clock,self.expires,self.owner_alive,self.revoked=clock,expires,owner_alive,revoked
        self.revoke,self.terminate=revoke,terminate;self.reason=None;self.termination_confirmed=False
        self.revocation_grace=revocation_grace
    def poll(self):
        if self.reason is not None:return self.reason
        reason='OWNER_LOST' if not self.owner_alive() else 'EXPIRED' if self.clock()>=self.expires else 'REVOKED' if self.revoked() else None
        if reason is None:return None
        self.reason=reason
        try:self.revoke()
        finally:
            try:
                if reason=='REVOKED' and self.revocation_grace is not None:self.revocation_grace()
            finally:self.terminate();self.termination_confirmed=True
        return reason

class Qualification:
    def __init__(self,platform,*,authorized=False):
        if not authorized:raise PermissionError('Active Q1 disabled pending explicit authorization')
        self.p=platform;self.state='NEW';self.events=[]
    def run(self):
        failure=None;result=None;cleanup=None
        try:
            self.state='PREFLIGHT';self.p.preflight();self.events.append('preflight')
            self.p.consume_once();self.events.append('consumed')
            self.state='WATCHDOG';self.p.arm_watchdog();self.events.append('watchdog_armed')
            self.state='STARTING';self.p.start_candidate();self.events.append('candidate_started')
            self.p.enroll_live();self.events.append('live_observations')
            self.p.check_admission();self.events.append('admitted')
            self.state='QUALIFYING';result=self.p.challenge_and_probe();self.events.append('observed_results')
            self.p.check_admission() # no late result accepted after expiry/loss
        except BaseException as error:
            failure={'type':type(error).__name__,'reason':str(error)[:512]}
            operation=getattr(self.p,'startup_operation',None)
            if self.state=='STARTING' and operation in STARTUP_OPERATIONS:
                failure['operation']=operation
                code=getattr(error,'winerror',None)
                if type(code) is int:failure['winerror']=code
        finally:
            self.state='CLEANING_UP'
            try:
                cleanup=self.p.cleanup()
                if type(cleanup) is not dict or not all(cleanup.get(k) is True for k in ('workers_exited','job_empty','profile_unloaded','account_disabled','service_disabled','handles_closed')):
                    raise PermissionError('Q1 cleanup unconfirmed')
            except BaseException as error:
                cleanup={'status':'CLEANUP_UNCONFIRMED','type':type(error).__name__,'reason':str(error)[:512],'observations':cleanup}
                if failure is None:failure={'type':'CleanupFailure','reason':str(error)[:512]}
        if failure is None and (not isinstance(result,dict) or result.get('passed') is not True):failure={'type':'CaseFailure','reason':'Q1 case requirements not met'}
        passed=failure is None and isinstance(result,dict) and result.get('passed') is True
        self.state='COMPLETE' if passed else 'FAILED'
        report={'scope':'HOST_ONLY_ACTIVE_Q1','evidence_kind':self.p.evidence_kind,'passed':passed,'state':self.state,
                'run_id':getattr(self.p,'run_id',None),'events':self.events,'failure':failure,'results':result,'cleanup':cleanup,'native_tutor_execution':False}
        try:self.p.record(report)
        except BaseException as error:
            report.update(passed=False,state='FAILED',recording_error=type(error).__name__)
        return report

"""Disabled-by-default active host-only Q1. Actual Windows observations only.
No installation, model, network, VMware or Kali operation exists in this mode.
"""
import argparse
import asyncio
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import os
from pathlib import Path,PureWindowsPath
import subprocess
import time
from uuid import uuid4
from .q1_native import Native,Job,LiveHandles,api
from .q1_io import BOOTSTRAP,LIVE,CHANGE,read_public,write_public,validate_manifest,seal_role,open_pipe
from .q1_bootstrap import Event,ExistingPrivileges
from .q1_service_control import CandidateService,account_flags,local_profile_policy
from .q1_lifecycle import Qualification
from .host_custody_enrollment import CODE_ROOT,STATE_ROOT,ACCOUNT_SID,OPERATOR_SID
from .host_readiness_endpoint import read_frame,write_frame
from .host_profile_pipe import WindowsProfilePeer
from .contracts import canonical
from .q1_documents import decode_document
from .q1_diagnostics import StartupDiagnostics

ACTIVE_Q1_ENABLED_BY_DEFAULT=False
CONTROL_PIPE=r'\\.\pipe\MyCyberAI-TutorCustody-Control-v1'
# Historical disposable component fixture only; not requested on SCM tokens.
# Retained for the pinned historical component script, not live admission.
SERVICE_TOKEN_SECURITY_ACCESS=0x000C0000 # WRITE_OWNER | WRITE_DAC

def profile_absent():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_USERS,ACCOUNT_SID):pass
        return False
    except FileNotFoundError:return True

def duplicate_inheritable(n,h):
    out=W.HANDLE();current=n.sec.current()
    if not api(n.k,'DuplicateHandle',[W.HANDLE,W.HANDLE,W.HANDLE,C.POINTER(W.HANDLE),W.DWORD,W.BOOL,W.DWORD],W.BOOL)(current,h,current,C.byref(out),0,True,2):raise C.WinError(C.get_last_error())
    return out.value


def startup_info_for_handles(handles):
    if (len(handles)!=3 or any(type(h) is not int or h<=0 for h in handles)
            or len(set(handles))!=3):raise PermissionError('Exact three startup handles required')
    # STARTUPINFO silently accepts arbitrary Python attributes; using the
    # constructor's documented keyword prevents an ignored spelling error.
    return subprocess.STARTUPINFO(lpAttributeList={'handle_list':list(handles)})


def duplicate_startup_handles(n,values):
    handles=[]
    try:
        for value in values:handles.append(duplicate_inheritable(n,value))
        return handles
    except BaseException:
        cleanup_failed=False
        for handle in reversed(handles):
            try:
                if not n.close(handle):cleanup_failed=True
            except BaseException:cleanup_failed=True
        if cleanup_failed:raise PermissionError('Startup duplicate cleanup unconfirmed')
        raise

class WindowsPlatform:
    evidence_kind='ACTUAL_WINDOWS_HOST_Q1'
    def __init__(self,manifest_path,manifest_sha):
        self.n=Native();self.n.operator()
        if PureWindowsPath(self.n.sec.identity()['image'])!=PureWindowsPath(CODE_ROOT)/'operator/python.exe':raise PermissionError('Installed protected operator image required')
        self.started_tick=self.n.tick();raw=Path(manifest_path).read_bytes()
        if len(raw)>2*1024*1024 or hashlib.sha256(raw).hexdigest()!=manifest_sha:raise PermissionError('Exact approved manifest required')
        self.m=validate_manifest(decode_document(raw));self.sha=manifest_sha
        self.run_id=str(uuid4());self.ctx=None;self.service=None;self.worker=None;self.control=None;self.event=None;self.watchdog=None
        self.process=None;self.privileges=None;self.closures=[];self.account_changed=False;self.start_changed=False;self.consumed=False;self.record_path=None
        self.extra_processes=[];self.live=LiveHandles(self.n)
        self.startup_diagnostics=None
    def preflight(self):
        self.n.operator()
        for role in ('operator','supervisor','authority','app'):self.closures.append(seal_role(self.n,self.m,role))
        self.service=CandidateService(self.n)
        if self.service.config()['start']!=4 or self.service.status()['state']!=1:raise PermissionError('Stopped disabled installed candidate required')
        self.service.qualification_config();local_profile_policy(self.n);self.before_flags=account_flags(self.n)
        if not self.before_flags&2 or not profile_absent():raise PermissionError('Disabled dedicated account and unloaded profile required')
        # Bootstrap/recovery must already exist from InstallDisabled. Never create
        # or repair a partial installation merely to advance qualification.
        for p in (BOOTSTRAP,Path(STATE_ROOT)/'recovery',Path(STATE_ROOT)/'public'):
            if not p.is_dir():raise PermissionError('Partial provisioning; explicit install review required')
            self.n.sec.acl(p,self.n.sec.system_writers())
    def consume_once(self):
        self.privileges=ExistingPrivileges(self.n);self.privileges.__enter__()
        self.record_path=Path(STATE_ROOT)/'recovery'/('q1-consumed-'+self.sha+'.json')
        write_public(self.n,self.record_path,{'manifest_sha256':self.sha,'run_id':self.run_id,'phase':'CONSUMED','operator':self.n.observe(self.n.sec.current())},exclusive=True,account_read=False)
        self.consumed=True
    def arm_watchdog(self):
        self.control=Job(self.n,'Global\\MyCyberAI-Q1-Control-'+self.run_id,kill_on_close=False,query_account=True)
        self.control.assign(self.n.sec.current())
        self.live.enroll('operator',self.n.sec.current(),self.control.handle,self.closures[0],sid=OPERATOR_SID,image=str(Path(CODE_ROOT)/'operator/python.exe'),elevated=True)
        self.worker=Job(self.n,'Global\\MyCyberAI-Q1-Workers-'+self.run_id,kill_on_close=True)
        self.event=Event(self.n,'Global\\MyCyberAI-Q1-Revoke-'+self.run_id,create=True)
        # Only query/sync to custody/probe. No ordinary VM_READ/DUP_HANDLE.
        grants=f'(A;;0x101000;;;{ACCOUNT_SID})(A;;0x101000;;;{OPERATOR_SID})'
        self.n.set_security(self.n.sec.current(),'O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)'+grants)
        token=self.n.token(self.n.sec.current(),0xf01ff)
        try:self.n.set_security(token,f'O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x8;;;{ACCOUNT_SID})(A;;0x8;;;{OPERATOR_SID})')
        finally:self.n.close(token)
        self.check_admission();tick=self.started_tick;boot=self.n.boot_observation()
        self.ctx={'version':1,'purpose':'HOST_ONLY_DISPOSABLE_Q1','phase':'PREPARING','run_id':self.run_id,
                  'operator_sid':OPERATOR_SID,'account_sid':ACCOUNT_SID,'operator':self.n.observe(self.n.sec.current()),
                  'watchdog':None,'manifest_sha256':hashlib.sha256((canonical(self.m)+'\n').encode()).hexdigest(),
                  'boot':boot,'issued_tick':tick,'expires_tick':tick+60000,'worker_job':self.worker.name,
                  'control_job':self.control.name,'revoke_event':'Global\\MyCyberAI-Q1-Revoke-'+self.run_id}
        write_public(self.n,CHANGE,self.m);write_public(self.n,LIVE,self.ctx)
        handles=duplicate_startup_handles(self.n,(self.worker.handle,self.control.handle,self.n.sec.current()))
        try:
            info=startup_info_for_handles(handles)
            self.startup_diagnostics=StartupDiagnostics(self.run_id,lambda value:write_public(self.n,Path(STATE_ROOT)/'recovery'/('q1-startup-'+self.run_id+'.json'),value,account_read=False))
            self.watchdog=subprocess.Popen([str(Path(CODE_ROOT)/'supervisor/python.exe'),'-I','-B','-m','mycyberai.tutor.q1_supervisor_startup','--run-id',self.run_id,'--watchdog',*(str(h) for h in handles)],
                startupinfo=info,close_fds=True,creationflags=subprocess.CREATE_NO_WINDOW,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,
                cwd=CODE_ROOT,env={'SystemRoot':self.n.sec.system_root()})
            self.startup_diagnostics.attach(self.watchdog.stderr)
        finally:
            for h in handles:self.n.close(h)
        actual=self.n.observe(self.watchdog._handle)
        if actual['sid']!=OPERATOR_SID or actual['elevated'] is not True or PureWindowsPath(actual['image'])!=PureWindowsPath(CODE_ROOT)/'supervisor/python.exe' or not self.n.member(self.watchdog._handle,self.control.handle):raise PermissionError('Actual independent watchdog launch rejected')
        self.live.enroll('supervisor',self.watchdog._handle,self.control.handle,self.closures[1],sid=OPERATOR_SID,image=str(Path(CODE_ROOT)/'supervisor/python.exe'),elevated=True)
        self.ctx['watchdog']=actual;self.ctx['phase']='ARMED';write_public(self.n,LIVE,self.ctx)
        armed=self._wait_record('q1-watchdog-armed.json',5000)
        if armed.get('watchdog')!=actual or armed.get('deadline_tick')!=self.ctx['expires_tick']:raise PermissionError('Watchdog arm receipt not bound to actual launch')
    def _wait_record(self,name,budget):
        end=min(self.ctx['expires_tick'],self.n.tick()+budget)
        while self.n.tick()<end:
            self.check_admission()
            try:
                r=read_public(self.n,BOOTSTRAP/name,32768)
                if r.get('run_id')==self.run_id:return r
            except FileNotFoundError:pass
            time.sleep(.02)
        raise TimeoutError('Q1 native startup receipt deadline')
    def start_candidate(self):
        self.startup_operation='ADMISSION'
        self.check_admission()
        self.startup_operation='ACCOUNT_QUERY'
        if account_flags(self.n)!=self.before_flags:raise PermissionError('Account flags drift before enable')
        self.startup_operation='ACCOUNT_ENABLE'
        account_flags(self.n,self.before_flags&~2);self.account_changed=True
        self.startup_operation='SERVICE_DEMAND'
        self.service.start_type(3);self.start_changed=True
        self.startup_operation='SERVICE_START'
        self.service.start()
        end=min(self.ctx['expires_tick'],self.n.tick()+5000)
        while self.n.tick()<end:
            self.startup_operation='ADMISSION';self.check_admission()
            self.startup_operation='SERVICE_STATUS';s=self.service.status()
            if s['state']==4 and s['pid']:
                self.startup_operation='PROCESS_OPEN';self.process=self.n.process(s['pid'],0x1fffff)
                self.startup_operation='PROCESS_IDENTITY';actual=self.n.observe(self.process)
                if actual['sid']!=ACCOUNT_SID or actual['elevated'] is not False or PureWindowsPath(actual['image'])!=PureWindowsPath(CODE_ROOT)/'authority/python.exe':raise PermissionError('Unowned service process; no blind termination')
                self.startup_operation='JOB_ASSIGN'
                self.worker.assign(self.process)
                self.startup_operation='LIVE_ENROLL'
                self.live.enroll('authority',self.process,self.worker.handle,self.closures[2],sid=ACCOUNT_SID,image=str(Path(CODE_ROOT)/'authority/python.exe'),elevated=False)
                self.startup_operation='PROCESS_SECURITY'
                self.n.set_security(self.process,f'O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{ACCOUNT_SID})(A;;0x101000;;;{OPERATOR_SID})')
                # observe() already queries actual token identity. Rewriting an
                # SCM-created token's owner/DACL is not an identity observation
                # and requires unrelated cross-account security-write access.
                # Preserve the SCM token descriptor. Native duplication-denial
                # probe remains mandatory before this Q1 can pass; no fallback.
                self.startup_operation='CONTEXT_WRITE'
                self.ctx['service']=actual;write_public(self.n,LIVE,self.ctx);return
            if s['state']==1:raise PermissionError('Native candidate startup failed')
            time.sleep(.02)
        raise TimeoutError('Native SCM startup deadline')
    def enroll_live(self):
        r=self._wait_record('q1-ready.json',12000)
        if r['watchdog']!=self.ctx['watchdog'] or r['service']!=self.ctx['service']:raise PermissionError('Native live enrollment changed')
    def check_admission(self):
        if self.n.tick()>=self.started_tick+60000:raise PermissionError('Global Q1 deadline exhausted')
        if self.ctx is None:return True
        if self.event.revoked() or self.n.tick()>=self.ctx['expires_tick'] or not self.n.same_boot(self.ctx['boot']):raise PermissionError('Q1 expired/revoked/boot changed')
        if self.watchdog:
            if not self.n.alive(self.watchdog._handle):
                code=self.watchdog.poll()
                detail=str(code) if type(code) is int else 'UNKNOWN'
                raise PermissionError('Independent supervisor not alive; exit_code='+detail)
            if self.n.observe(self.watchdog._handle)!=self.ctx['watchdog']:
                raise PermissionError('Independent supervisor identity drift')
        for role in ('operator','supervisor','authority'):
            if role in self.live.rows:self.live.verify(role)
        return True
    def rpc(self,method,parameters):
        self.check_admission()
        async def transact():
            endpoint=open_pipe(self.n,CONTROL_PIPE,self.check_admission)
            try:
                async with asyncio.timeout(2):
                    if self._server_pid(endpoint)!=self.ctx['service']['pid']:raise PermissionError('Wrong native custody endpoint')
                    await write_frame(endpoint,{'version':1,'method':method,'parameters':parameters});r=await read_frame(endpoint)
                    self.check_admission();return r['result']
            finally:
                if await endpoint.close() is not True:raise PermissionError('Q1 client cleanup unconfirmed')
        return asyncio.run(transact())
    def _server_pid(self,e):
        pid=W.ULONG()
        if not api(self.n.k,'GetNamedPipeServerProcessId',[W.HANDLE,C.POINTER(W.ULONG)],W.BOOL)(e.handle,C.byref(pid)):raise C.WinError(C.get_last_error())
        if self.n.observe(self.process)!=self.ctx['service']:raise PermissionError('Native custody process changed')
        return int(pid.value)
    def challenge_and_probe(self):
        challenge=self.rpc('q1.challenge',{'run_id':self.run_id,'nonce':str(uuid4())})
        from .q1_probe import run_probe
        probe=run_probe(self,challenge)
        counts=self.rpc('q1.results',{'run_id':self.run_id})
        passed=all(challenge.get(k) is True for k in ('dpapi_roundtrip','ed25519_verified','aead_roundtrip')) and probe.get('passed') is True and counts['private_operations']==1 and counts['challenge_completed'] is True and counts['rejected_connections']>=1
        return {'passed':passed,'challenge':challenge,'native_probe':probe,'counts':counts,'native_linux_execution':False}
    def cleanup(self):
        cleanup_end=self.n.tick()+8000
        result={'workers_exited':self.process is None,'job_empty':self.worker is None,'profile_unloaded':False,
                'account_disabled':False,'service_disabled':False,'handles_closed':True}
        failure=[]
        def attempt(label,action):
            try:return action()
            except BaseException as error:failure.append(label+':'+type(error).__name__);return None
        try:
            if self.event:attempt('REVOKE',self.event.set)
            if self.worker:
                # Give only the already-enrolled service a normal SCM release
                # opportunity. No raw-PID stop and no foreign profile unload.
                if self.process and 'authority' in self.live.rows and self.n.alive(self.process):
                    attempt('OWNED_SERVICE_STOP',lambda:self.service.stop_owned(self.process,self.worker.handle,self.live.verify('authority')))
                    attempt('GRACEFUL_SERVICE_EXIT',lambda:self.n.wait(self.process,max(0,min(1000,cleanup_end-self.n.tick()))))
                attempt('OWNED_JOB_TERMINATE',self.worker.terminate)
                if self.process:result['workers_exited']=self.n.wait(self.process,max(0,min(5000,cleanup_end-self.n.tick())))
                result['job_empty']=self.worker.active()==0
            for h in list(self.extra_processes):
                if not self.n.wait(h,0):api(self.n.k,'TerminateProcess',[W.HANDLE,W.UINT],W.BOOL)(h,1)
                exited=self.n.wait(h,max(0,min(2000,cleanup_end-self.n.tick())))
                result['workers_exited']=exited and result['workers_exited']
                if exited:
                    if 'app' in self.live.rows:self.live.retire_exited('app')
                    self.n.close(h);self.extra_processes.remove(h)
                else:failure.append('OWNED_PROBE_EXIT_UNCONFIRMED')
            if self.watchdog:
                try:self.watchdog.wait(timeout=max(0,(cleanup_end-self.n.tick())/1000))
                except subprocess.TimeoutExpired:failure.append('PROFILE_OWNER_STILL_RUNNING_NO_BLIND_KILL')
                if self.watchdog.poll() is not None:
                    try:
                        r=read_public(self.n,BOOTSTRAP/'q1-watchdog-result.json',32768)
                        if r.get('run_id')==self.run_id:result['profile_unloaded']=r.get('profile_unloaded') is True and profile_absent();result['handles_closed']=r.get('handles_closed') is True
                        else:failure.append('STALE_CLEANUP_RECEIPT')
                    except FileNotFoundError:result['profile_unloaded']=profile_absent();failure.append('PROFILE_OWNER_LOST_NO_RECEIPT')
        except BaseException as error:failure.append('WORKER_CLEANUP:'+type(error).__name__)
        finally:
            # Restoration is independent of worker/profile/query failures.
            def restore_account():
                if not self.account_changed:return
                current=account_flags(self.n)
                if (current^self.before_flags)&~2:
                    failure.append('ACCOUNT_FLAGS_DRIFT');account_flags(self.n,current|2)
                else:account_flags(self.n,self.before_flags)
            attempt('ACCOUNT_RESTORE',restore_account)
            result['account_disabled']=attempt('ACCOUNT_VERIFY',lambda:bool(account_flags(self.n)&2)) is True
            if self.start_changed:attempt('SERVICE_DISABLE',lambda:self.service.start_type(4))
            if self.service:result['service_disabled']=attempt('SERVICE_VERIFY',lambda:self.service.config()['start']==4 and self.service.status()['state']==1) is True
            if self.watchdog is None:result['profile_unloaded']=attempt('PROFILE_VERIFY',profile_absent) is True
            def close_context():
                if self.ctx:self.ctx['phase']='CLOSED';write_public(self.n,LIVE,self.ctx)
            attempt('CONTEXT_CLOSE',close_context)
            for closure in self.closures:attempt('CLOSURE_RELEASE',closure.release)
            if self.process:
                result['handles_closed']=attempt('PROCESS_CLOSE',lambda:self.n.close(self.process)) is True and result['handles_closed'];self.process=None
            if self.watchdog and self.watchdog.poll() is not None:attempt('WATCHDOG_HANDLE_CLOSE',self.watchdog._handle.Close)
            for resource in (self.worker,self.control,self.event):
                if resource:attempt('RESOURCE_CLOSE',resource.close)
            if self.service:attempt('SCM_HANDLE_CLOSE',self.service.close)
            diagnostics=getattr(self,'startup_diagnostics',None)
            if diagnostics is not None:
                snapshot=attempt('STARTUP_DIAGNOSTIC_DRAIN',lambda:diagnostics.finish(self.watchdog.poll() if self.watchdog else None))
                if snapshot is None or snapshot.get('reader_alive') or snapshot.get('reader_failed'):
                    failure.append('STARTUP_DIAGNOSTIC_HANDLE_UNCONFIRMED')
            if self.privileges:attempt('PRIVILEGES_RESTORE',lambda:self.privileges.__exit__(None,None,None));self.privileges=None
        if failure:result['uncertainty']=failure;result['handles_closed']=False
        if self.n.tick()>cleanup_end:result['cleanup_deadline_exceeded']=True;result['handles_closed']=False
        return result
    def record(self,report):
        diagnostics=getattr(self,'startup_diagnostics',None)
        if diagnostics is not None:
            try:
                report['supervisor_startup']=diagnostics.snapshot()
                if any(report['supervisor_startup'].get(k) for k in ('sink_failed','reader_failed','reader_alive')):
                    report.update(passed=False,state='FAILED',diagnostic_failure=True)
            except BaseException:report['supervisor_startup']={'sink_failed':True}
        if self.consumed:
            with ExistingPrivileges(self.n):write_public(self.n,Path(STATE_ROOT)/'recovery'/('q1-result-'+self.run_id+'.json'),report,account_read=False)

def run_active(path,sha,*,authorized=False):
    if not authorized:raise PermissionError('Active Q1 disabled; explicit operator authorization required')
    return Qualification(WindowsPlatform(path,sha),authorized=True).run()

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--manifest');p.add_argument('--manifest-sha256');p.add_argument('--authorize-active-q1',action='store_true');p.add_argument('--preflight-only',action='store_true');p.add_argument('--watchdog',nargs=3,type=int);p.add_argument('--probe')
    a=p.parse_args()
    if a.watchdog:
        if a.authorize_active_q1 or a.manifest or a.manifest_sha256 or a.preflight_only or a.probe:raise PermissionError('Fixed watchdog purpose only')
        from .q1_watchdog import watchdog
        watchdog(*a.watchdog);return
    if a.probe:
        if a.authorize_active_q1 or a.manifest or a.manifest_sha256 or a.preflight_only:raise PermissionError('Fixed probe purpose only')
        from .q1_probe import probe_main
        probe_main(a.probe);return
    if not a.manifest or not a.manifest_sha256:raise PermissionError('Exact approved manifest required')
    if a.preflight_only:
        if a.authorize_active_q1:raise PermissionError('Read-only preflight cannot authorize active work')
        platform=WindowsPlatform(a.manifest,a.manifest_sha256)
        try:platform.preflight();print(json.dumps({'scope':'READ_ONLY_ACTIVE_Q1_PREFLIGHT','changes_performed':False,'operator_sid':OPERATOR_SID,'status':'PREREQUISITES_OBSERVED_NOT_ACCEPTANCE'}))
        finally:
            for closure in platform.closures:closure.release()
            if platform.service:platform.service.close()
        return
    report=run_active(a.manifest,a.manifest_sha256,authorized=a.authorize_active_q1);print(json.dumps(report,indent=2))
    if not report['passed']:raise SystemExit(2)

if __name__=='__main__':main()

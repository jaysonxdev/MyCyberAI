"""Independent elevated watchdog/profile owner, outside the worker kill job.
Only starts from whitelisted native handle inheritance and protected context.
"""
import asyncio
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path,PureWindowsPath
import threading
import time
from .q1_native import Native,Job,api
from .q1_io import read_public,write_public,LIVE,CHANGE,BOOTSTRAP,seal_role,validate_manifest
from .q1_bootstrap import Event,ExistingPrivileges
from .q1_service_control import CandidateService,account_flags,local_profile_policy
from .host_custody_enrollment import CODE_ROOT,OPERATOR_SID,ACCOUNT_SID
from .host_profile_supervisor import WindowsProfileSupervisor
from .host_profile_lifecycle import ProfileLease
from .host_profile_pipe import WindowsProfilePipe,WindowsProfilePeer
from .host_readiness_endpoint import ReadinessEndpoint
from .protocol import exact,uuid
from .q1_lifecycle import DeadlineWatchdog

# LoadUserProfileW requires these three rights, not TOKEN_ALL_ACCESS.
PROFILE_TOKEN_ACCESS=0x000E # TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE


def bounded_revocation_grace(n,parent,expires,stop):
    """At most1s; keep checking hard expiry and parent loss during the grace."""
    end=min(expires,n.tick()+1000)
    while n.tick()<end and n.alive(parent):
        if stop.wait(max(0,min(.02,(end-n.tick())/1000))):return

def independent_restoration(disable_account,disable_service):
    """A failed account query must not skip disabling the owned service."""
    result={}
    for name,operation in (('account_disabled',disable_account),('service_disabled',disable_service)):
        try:result[name]=operation() is True
        except BaseException as error:result[name]=False;result[name+'_error']=type(error).__name__
    return result


def cleanup_enrolled_worker(n,event,job,process,profile,service,result,profile_absent,*,before_terminate=None):
    """Independent cleanup attempts; never invent an unload lease or kill a PID.

    Revocation/termination failure must not skip handle close or observation.
    Profile release is permitted only through the original owner after exit.
    """
    errors=[]
    def attempt(label,operation):
        try:return operation()
        except BaseException as error:
            errors.append(label+':'+type(error).__name__);return None
    attempt('REVOKE',event.set)
    if before_terminate is not None:attempt('NORMAL_STOP_GRACE',before_terminate)
    attempt('OWNED_JOB_TERMINATE',job.terminate)
    exited=attempt('WORKER_EXIT',lambda:n.wait(process,5000)) if process else None
    result['workers_exited']=exited is True
    result['job_empty']=attempt('JOB_QUERY',job.active)==0
    if profile is not None:
        if exited is True:attempt('OWNED_PROFILE_RELEASE',profile.close_after_service_exit)
        else:errors.append('PROFILE_RELEASE_BLOCKED_WORKER_EXIT_UNCONFIRMED')
    # Absence is an independent native observation, not an inferred unload.
    result['profile_unloaded']=attempt('PROFILE_ABSENCE',profile_absent) is True
    attempt('SERVICE_HANDLE_CLOSE',service.close)
    if errors:result['cleanup_errors']=errors
    return not errors

def inherited(native,value):
    flags=W.DWORD()
    if type(value) is not int or value<=0 or not api(native.k,'GetHandleInformation',[W.HANDLE,C.POINTER(W.DWORD)],W.BOOL)(value,C.byref(flags)):
        raise PermissionError('Actual inherited native handle required')
    if not flags.value&1:raise PermissionError('Whitelisted inheritance flag missing')
    if not api(native.k,'SetHandleInformation',[W.HANDLE,W.DWORD,W.DWORD],W.BOOL)(value,1,0):raise PermissionError('Could not clear inherited handle flag')
    return value

def watchdog(worker_value,control_value,parent_value,*,diagnostic=None):
    startup=[];handed_off=[False]
    def phase(name,error=None):
        if diagnostic:
            try:diagnostic(name,error)
            except BaseException:pass
    try:
        return _watchdog(worker_value,control_value,parent_value,phase,startup,handed_off)
    finally:
        # Before the main cleanup owner is initialized, unwind each resource
        # independently. OS process exit is not used as a substitute here.
        if not handed_off[0]:
            closed=True
            for close in reversed(startup):
                try:
                    if close() is False:raise PermissionError('Startup close unconfirmed')
                except BaseException as error:
                    closed=False;phase('STARTUP_CLEANUP_FAILURE',error)
            if closed:phase('STARTUP_CLEANUP_COMPLETE')


def _watchdog(worker_value,control_value,parent_value,phase,startup,handed_off):
    phase('NATIVE_IDENTITY')
    n=Native();n.operator()
    if PureWindowsPath(n.sec.identity()['image'])!=PureWindowsPath(CODE_ROOT)/'supervisor/python.exe':raise PermissionError('Protected supervisor image required')
    phase('CONTEXT')
    c=read_public(n,LIVE,32768);m=validate_manifest(read_public(n,CHANGE));uuid(c['run_id'])
    if c.get('operator_sid')!=OPERATOR_SID or c.get('account_sid')!=ACCOUNT_SID or c.get('purpose')!='HOST_ONLY_DISPOSABLE_Q1' or c['expires_tick']-c['issued_tick']!=60000:
        raise PermissionError('Exact Q1 identity/budget required')
    phase('HANDLES')
    phase('WORKER_HANDLE')
    worker_handle=inherited(n,worker_value);startup.append(lambda:n.close(worker_handle))
    phase('CONTROL_HANDLE')
    control_handle=inherited(n,control_value);startup.append(lambda:n.close(control_handle))
    phase('PARENT_HANDLE')
    parent=inherited(n,parent_value);startup.append(lambda:n.close(parent))
    phase('PARENT_IDENTITY')
    if n.observe(parent)!=c['operator']:raise PermissionError('Actual protected parent identity required')
    phase('PARENT_PID')
    if n.observe(parent)['pid']!=os.getppid():raise PermissionError('Actual protected parent identity required')
    phase('PARENT_LIVENESS')
    if not n.alive(parent):raise PermissionError('Actual protected parent identity required')
    phase('SUPERVISOR_JOB')
    if not n.member(n.sec.current(),control_handle):raise PermissionError('Inherited control job mismatch')
    phase('PARENT_JOB')
    if not n.member(parent,control_handle):raise PermissionError('Inherited control job mismatch')
    phase('WORKER_JOB_QUERY')
    job=object.__new__(Job);job.n=n;job.handle=worker_handle;job.name=c['worker_job'];job.active() # native handle type/query proof
    phase('RESOURCES')
    event=Event(n,c['revoke_event'],modify=True);startup.append(event.close)
    closure=seal_role(n,m,'supervisor');startup.append(closure.release)
    authority=seal_role(n,m,'authority');startup.append(authority.release)
    result={'scope':'INDEPENDENT_Q1_WATCHDOG','run_id':c['run_id'],'profile_unloaded':False,'workers_exited':False,'job_empty':False,'handles_closed':False}
    stop=threading.Event();profile=None;lease=None;process=None;token=None;server_thread=None
    def live():return not event.revoked() and n.tick()<c['expires_tick'] and n.same_boot(c['boot']) and n.alive(parent) and closure.check() is True
    # Normal revocation allows the controller's bounded SCM stop to run first.
    # Hard expiry and parent loss never receive this grace period.
    deadline=DeadlineWatchdog(n.tick,c['expires_tick'],lambda:n.alive(parent),event.revoked,event.set,job.terminate,revocation_grace=lambda:bounded_revocation_grace(n,parent,c['expires_tick'],stop))
    def enforce():
        while not stop.wait(.02):
            try:
                if deadline.poll() is not None:result['termination_reason']=deadline.reason;return
                if not live():event.set();job.terminate();result['termination_reason']='NATIVE_PROOF_LOST';return
            except BaseException:
                try:event.set();job.terminate()
                except BaseException:pass
                return
    timer=threading.Thread(target=enforce,name='independent-q1-deadline',daemon=True)
    def stop_startup_timer():
        stop.set()
        if timer.ident is not None:timer.join(1)
        return not timer.is_alive()
    startup.append(stop_startup_timer)
    timer.start()
    handed_off[0]=True
    try:
        with ExistingPrivileges(n):
            n.set_security(n.sec.current(),f'O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x101000;;;{ACCOUNT_SID})(A;;0x101000;;;{OPERATOR_SID})')
            own=n.token(n.sec.current(),0xf01ff)
            try:n.set_security(own,f'O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x8;;;{ACCOUNT_SID})(A;;0x8;;;{OPERATOR_SID})')
            finally:n.close(own)
            # Controller does not enable/start the account until this receipt.
            write_public(n,BOOTSTRAP/'q1-watchdog-armed.json',{'run_id':c['run_id'],'watchdog':n.observe(n.sec.current()),'deadline_tick':c['expires_tick']})
            phase('WATCHDOG_READY')
            service=CandidateService(n)
            try:
                end=min(c['expires_tick'],n.tick()+15000)
                while live() and n.tick()<end:
                    status=service.status()
                    if status['state']==4 and status['pid']:
                        h=n.process(status['pid'],0x1fffff)
                        # Acquire cleanup ownership before any fallible observation
                        # or job assignment. A handle is not authority to kill it.
                        process=h
                        observed=n.observe(h)
                        if observed['sid']!=ACCOUNT_SID or observed['elevated'] is not False or PureWindowsPath(observed['image'])!=PureWindowsPath(CODE_ROOT)/'authority/python.exe':raise PermissionError('Unowned SCM process during watchdog enrollment')
                        job.assign(h);process=h;break
                    time.sleep(.02)
                if process is None:raise TimeoutError('Native service/job enrollment unavailable')
                actual=n.observe(process)
                if actual['sid']!=ACCOUNT_SID or actual['elevated'] is not False:raise PermissionError('Wrong native custody token')
                token=n.token(process,PROFILE_TOKEN_ACCESS)
                local_profile_policy(n)
                profile=WindowsProfileSupervisor(token,m['qualification']['expected_profile_path'],live,held_service_process=process,held_service_job=worker_handle,enabled=True)
                lease=ProfileLease(profile,enabled=True);lease.acquire({'stage':'H-SERIAL-CUSTODY-Q1','sid':ACCOUNT_SID,'profile_changes_approved':True,'disposable_only':True})
                peer=WindowsProfilePeer(process,worker_handle,authority,actual['pid'],actual['start_identity'],enabled=True)
                class StatusServer:
                    def status(self,request):
                        exact(request,{'version','run_id','nonce'});uuid(request['nonce'])
                        if type(request['version']) is not int or request['version']!=2 or request['run_id']!=c['run_id'] or not live():raise PermissionError('Stale Q1 readiness request')
                        lease.require_ready();observed=n.observe(process)
                        return {'version':2,'run_id':c['run_id'],'nonce':request['nonce'],'boot_id':c['boot']['id'],
                                'service_pid':observed['pid'],'service_start':observed['start_identity'],'authentication_id':profile.service_authentication_id(),
                                'worker_job':c['worker_job'],'job_member':n.member(process,worker_handle),'profile_ready':True}
                def serve():
                    while live() and not stop.is_set():
                        endpoint=ReadinessEndpoint(WindowsProfilePipe(live,server=True,enabled=True),peer,StatusServer(),enabled=True)
                        try:asyncio.run(endpoint.serve_once())
                        except TimeoutError:continue # idle public readiness, not replayed execution
                        except BaseException:
                            if live():result['readiness_failure']=True;event.set()
                            return
                server_thread=threading.Thread(target=serve,name='q1-native-profile-server',daemon=True);server_thread.start()
                write_public(n,BOOTSTRAP/'q1-ready.json',{'run_id':c['run_id'],'watchdog':n.observe(n.sec.current()),'service':actual,'profile_ready':True})
                while live():time.sleep(.02)
            finally:
                def profile_absent():
                    import winreg
                    try:
                        with winreg.OpenKey(winreg.HKEY_USERS,ACCOUNT_SID):pass
                    except FileNotFoundError:return True
                    return False
                def normal_stop():
                    if process and n.alive(process):
                        service.stop_owned(process,worker_handle,n.observe(process))
                        n.wait(process,1000)
                    else:
                        # The controller may own the service even if this
                        # observer missed its RUNNING interval; never signal
                        # an unverified PID, but don't race its normal stop.
                        stop.wait(1)
                cleanup_enrolled_worker(n,event,job,process,profile,service,result,profile_absent,before_terminate=normal_stop)
    except BaseException as error:result['failure']={'type':type(error).__name__,'reason':str(error)[:256]}
    finally:
        stop.set();timer.join(1)
        if server_thread:server_thread.join(2)
        # Independent restoration survives parent/controller loss. Preserve all
        # unrelated flags, never reset password/groups or grant a new privilege.
        def disable_account():
            flags=account_flags(n);account_flags(n,flags|2)
            return bool(account_flags(n)&2)
        def disable_service():
            restore_service=CandidateService(n)
            try:restore_service.start_type(4);return restore_service.config()['start']==4 and restore_service.status()['state']==1
            finally:restore_service.close()
        result.update(independent_restoration(disable_account,disable_service))
        closed=True
        for resource in (closure,authority):
            try:resource.release()
            except BaseException:closed=False
        for h in (token,process,parent,control_handle):
            if h:
                try:closed=bool(n.close(h)) and closed
                except BaseException:closed=False
        for resource in (job,event):
            try:resource.close()
            except BaseException:closed=False
        result['handles_closed']=closed and not result.get('cleanup_errors') and not timer.is_alive() and (server_thread is None or not server_thread.is_alive())
        # Public result persists even on failure; no private key/profile content.
        with ExistingPrivileges(n):write_public(n,BOOTSTRAP/'q1-watchdog-result.json',result)
    return result

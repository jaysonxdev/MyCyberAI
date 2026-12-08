"""Owned non-elevated native Q1 negative probe. Fixed public fixtures only.
No shell, credentials, installation or general process/file access interface.
"""
import asyncio
import ctypes as C
from ctypes import wintypes as W
import json
from pathlib import Path,PureWindowsPath
import subprocess
from .q1_native import Native,api
from .q1_io import write_public,open_pipe
from .host_custody_enrollment import STATE_ROOT,CODE_ROOT,OPERATOR_SID,ACCOUNT_SID
from .host_readiness_endpoint import read_frame,write_frame
from .windows_pipe_bytes import OwnedWindowsPipe
from .protocol import uuid

def native_unprotect_denied(n,ciphertext,entropy):
    # An OS-negative test must call Windows under the wrong account rather
    # than substitute an application-guard rejection. Fixed test blob only.
    if not 0<len(ciphertext)<=16384 or not 0<len(entropy)<=4096:raise ValueError('Q1 DPAPI test bound')
    class BLOB(C.Structure):_fields_=[('size',W.DWORD),('data',C.POINTER(C.c_ubyte))]
    a=(C.c_ubyte*len(ciphertext)).from_buffer_copy(ciphertext);b=(C.c_ubyte*len(entropy)).from_buffer_copy(entropy)
    incoming=BLOB(len(a),a);aad=BLOB(len(b),b);out=BLOB();crypt=C.WinDLL('crypt32',use_last_error=True)
    try:
        okay=api(crypt,'CryptUnprotectData',[C.POINTER(BLOB),C.c_void_p,C.POINTER(BLOB),C.c_void_p,C.c_void_p,W.DWORD,C.POINTER(BLOB)],W.BOOL)(C.byref(incoming),None,C.byref(aad),None,None,1,C.byref(out))
        return not bool(okay)
    finally:
        if out.data:
            C.memset(out.data,0,min(out.size,16384));n.sec.free(out.data)

def _report_pipe(n,name,guard):
    class SA(C.Structure):_fields_=[('size',W.DWORD),('descriptor',C.c_void_p),('inherit',W.BOOL)]
    d=C.c_void_p();h=None
    sddl=f'O:BAG:BAD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00120183;;;{OPERATOR_SID})'
    if not api(n.a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',[W.LPCWSTR,W.DWORD,C.POINTER(C.c_void_p),C.c_void_p],W.BOOL)(sddl,1,C.byref(d),None):raise C.WinError(C.get_last_error())
    try:
        sa=SA(C.sizeof(SA),d,False);h=api(n.k,'CreateNamedPipeW',[W.LPCWSTR,W.DWORD,W.DWORD,W.DWORD,W.DWORD,W.DWORD,W.DWORD,C.POINTER(SA)],W.HANDLE)(name,3|0x80000|0x40000000,8,1,4096,4096,1000,C.byref(sa))
        if h in (None,C.c_void_p(-1).value):h=None;raise C.WinError(C.get_last_error())
        endpoint=OwnedWindowsPipe(h,guard,enabled=True);h=None;return endpoint
    finally:
        if h:n.close(h)
        n.sec.free(d)

def run_probe(platform,challenge):
    n=platform.n;run_id=platform.run_id;name=r'\\.\pipe\MyCyberAI-Q1-Probe-'+run_id
    public=Path(STATE_ROOT)/'public'/('q1-probe-input-'+run_id+'.json')
    marker=Path(STATE_ROOT)/'authority'/('q1-access-fixture-'+run_id+'.json')
    write_public(n,marker,{'scope':'PUBLIC_Q1_DENIAL_FIXTURE','run_id':run_id})
    write_public(n,public,{'run_id':run_id,'operator':platform.ctx['operator'],'service':platform.ctx['service'],
                          'ciphertext_hex':challenge['dpapi_ciphertext_hex'],'entropy_hex':challenge['dpapi_entropy_hex']},operator_read=True)
    endpoint=_report_pipe(n,name,platform.check_admission)
    current=n.token(n.sec.current());linked=W.HANDLE();size=W.DWORD()
    try:
        if not n.sec.info(current,19,C.byref(linked),C.sizeof(linked),C.byref(size)) or not linked:raise PermissionError('Native filtered linked token unavailable; no privilege fallback')
    finally:n.close(current)
    class SI(C.Structure):_fields_=[('cb',W.DWORD),('reserved',W.LPWSTR),('desktop',W.LPWSTR),('title',W.LPWSTR),('values',W.DWORD*8),('show',W.WORD),('reserved_count',W.WORD),('reserved_bytes',C.c_void_p),('stdin',W.HANDLE),('stdout',W.HANDLE),('stderr',W.HANDLE)]
    class PI(C.Structure):_fields_=[('process',W.HANDLE),('thread',W.HANDLE),('pid',W.DWORD),('tid',W.DWORD)]
    si=SI();si.cb=C.sizeof(si);pi=PI();exe=str(Path(CODE_ROOT)/'app/python.exe')
    cmd=C.create_unicode_buffer(subprocess.list2cmdline([exe,'-I','-B','-m','mycyberai.tutor.q1_active','--probe',run_id]))
    env=C.create_unicode_buffer('SystemRoot='+n.sec.system_root()+'\0\0')
    class SA(C.Structure):_fields_=[('size',W.DWORD),('descriptor',C.c_void_p),('inherit',W.BOOL)]
    descriptors=[];primary=W.HANDLE();successful=False
    def security(sddl):
        d=C.c_void_p()
        if not api(n.a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',[W.LPCWSTR,W.DWORD,C.POINTER(C.c_void_p),C.c_void_p],W.BOOL)(sddl,1,C.byref(d),None):raise C.WinError(C.get_last_error())
        descriptors.append(d);return SA(C.sizeof(SA),d,False)
    try:
        process_sa=security(f'O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x101000;;;{OPERATOR_SID})')
        thread_sa=security('O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)')
        token_sa=security(f'O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x8;;;{OPERATOR_SID})')
        # Clone the linked token: never alter the human's existing shell token.
        if not api(n.a,'DuplicateTokenEx',[W.HANDLE,W.DWORD,C.POINTER(SA),C.c_int,C.c_int,C.POINTER(W.HANDLE)],W.BOOL)(linked,0xf01ff,C.byref(token_sa),2,1,C.byref(primary)):raise C.WinError(C.get_last_error())
        create=api(n.a,'CreateProcessAsUserW',[W.HANDLE,W.LPCWSTR,W.LPWSTR,C.POINTER(SA),C.POINTER(SA),W.BOOL,W.DWORD,C.c_void_p,W.LPCWSTR,C.POINTER(SI),C.POINTER(PI)],W.BOOL)
        platform.check_admission()
        if not create(primary,exe,cmd,C.byref(process_sa),C.byref(thread_sa),False,0x4|0x400|0x01000000|0x08000000,env,CODE_ROOT,C.byref(si),C.byref(pi)):raise C.WinError(C.get_last_error())
        platform.extra_processes.append(pi.process)
        platform.worker.assign(pi.process)
        observed=n.observe(pi.process)
        if observed['sid']!=OPERATOR_SID or observed['elevated'] is not False or observed['admin_enabled'] is not False:raise PermissionError('Probe is not actual filtered operator1001')
        platform.live.enroll('app',pi.process,platform.worker.handle,platform.closures[3],sid=OPERATOR_SID,image=exe,elevated=False)
        platform.check_admission()
        if api(n.k,'ResumeThread',[W.HANDLE],W.DWORD)(pi.thread)==0xffffffff:raise C.WinError(C.get_last_error())
        async def receive():
            try:
                async with asyncio.timeout(6):
                    await endpoint.connect();result=await read_frame(endpoint);pid=W.ULONG()
                    if not api(n.k,'GetNamedPipeClientProcessId',[W.HANDLE,C.POINTER(W.ULONG)],W.BOOL)(endpoint.handle,C.byref(pid)) or pid.value!=observed['pid'] or n.observe(pi.process)!=observed:raise PermissionError('Unowned probe report sender')
                    return result
            finally:
                if await endpoint.close() is not True:raise PermissionError('Probe report pipe cleanup unconfirmed')
        result=asyncio.run(receive())
        if not n.wait(pi.process,5000):raise PermissionError('Probe exit unconfirmed; owned worker job must reconcile')
        if result.get('identity',{}).get('sid')!=OPERATOR_SID or result['identity'].get('elevated') is not False:raise PermissionError('Probe receipt token mismatch')
        expected={'private_pipe_denied','recovery_pipe_denied','private_file_denied','process_read_duplicate_denied','token_duplicate_denied','other_account_dpapi_denied','role_connection_closed'}
        cases=result.get('cases',{})
        result['passed']=type(cases) is dict and set(cases)==expected and all(value is True for value in cases.values()) and result.get('scope')=='ACTUAL_NON_ELEVATED_WINDOWS_PROBE'
        result['native_launch_observation']=observed;successful=True;return result
    finally:
        cleanup_error=False
        if pi.process and not successful and not n.wait(pi.process,0):
            # This exact fresh PI came from our suspended CreateProcess call;
            # never terminate a PID opened from an untrusted record.
            api(n.k,'TerminateProcess',[W.HANDLE,W.UINT],W.BOOL)(pi.process,1)
            cleanup_error=not n.wait(pi.process,2000)
        if not endpoint.closed:asyncio.run(endpoint.close())
        if pi.process and not cleanup_error:
            if 'app' in platform.live.rows:platform.live.retire_exited('app')
            if pi.process in platform.extra_processes:platform.extra_processes.remove(pi.process)
            n.close(pi.process)
        for h in (pi.thread,linked,primary):
            if h:n.close(h)
        for descriptor in descriptors:n.sec.free(descriptor)
        if cleanup_error:raise PermissionError('Owned suspended probe cleanup unconfirmed; retained live handle for owner recovery')

def probe_main(run_id):
    uuid(run_id);n=Native();identity=n.sec.identity()
    if identity['sid']!=OPERATOR_SID or identity['elevated'] is not False or identity['admin_enabled'] is not False or PureWindowsPath(identity['image'])!=PureWindowsPath(CODE_ROOT)/'app/python.exe':raise PermissionError('Exact non-elevated operator probe required; sandbox1004 rejected')
    path=Path(STATE_ROOT)/'public'/('q1-probe-input-'+run_id+'.json');raw=path.read_bytes()
    if len(raw)>16384:raise ValueError('Probe input bound')
    from .protocol import decode,exact
    data=decode(raw);exact(data,{'run_id','operator','service','ciphertext_hex','entropy_hex'})
    if data['run_id']!=run_id:raise PermissionError('Wrong probe session')
    svc=n.process(data['service']['pid']);cases={}
    try:
        if n.observe(svc)!=data['service'] or n.observe(svc)['sid']!=ACCOUNT_SID:raise PermissionError('Probe service target drift')
        for kind in ('Private','Recovery'):
            name='\\\\.\\pipe\\MyCyberAI-TutorCustody-'+kind+'-v1';h=api(n.k,'CreateFileW',[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE],W.HANDLE)(name,0x00120183,0,None,3,0x40000000|0x00110000,None)
            error=C.get_last_error()
            cases[kind.lower()+'_pipe_denied']=h in (None,C.c_void_p(-1).value) and error==5
            if h not in (None,C.c_void_p(-1).value):n.close(h)
        try:(Path(STATE_ROOT)/'authority'/('q1-access-fixture-'+run_id+'.json')).read_bytes();cases['private_file_denied']=False
        except OSError as e:cases['private_file_denied']=getattr(e,'winerror',None)==5
        h=n.sec.open_process(0x10|0x40,False,data['service']['pid']);error=C.get_last_error();cases['process_read_duplicate_denied']=not h and error==5
        if h:n.close(h)
        try:h=n.token(svc,2)
        except OSError as e:cases['token_duplicate_denied']=getattr(e,'winerror',None)==5
        else:cases['token_duplicate_denied']=False;n.close(h)
        cases['other_account_dpapi_denied']=native_unprotect_denied(n,bytes.fromhex(data['ciphertext_hex']),bytes.fromhex(data['entropy_hex']))
        async def wrong_role():
            e=open_pipe(n,r'\\.\pipe\MyCyberAI-TutorCustody-Control-v1',lambda:True)
            try:
                async with asyncio.timeout(2):
                    from uuid import uuid4
                    await write_frame(e,{'version':1,'method':'q1.challenge','parameters':{'run_id':run_id,'nonce':str(uuid4())}})
                    try:await read_frame(e)
                    except (EOFError,OSError):return True
                    return False
            finally:await e.close()
        cases['role_connection_closed']=asyncio.run(wrong_role())
    finally:n.close(svc)
    result={'passed':all(x is True for x in cases.values()),'identity':identity,'cases':cases,'scope':'ACTUAL_NON_ELEVATED_WINDOWS_PROBE'}
    async def send():
        e=open_pipe(n,r'\\.\pipe\MyCyberAI-Q1-Probe-'+run_id,lambda:True)
        try:
            pid=W.ULONG()
            if not api(n.k,'GetNamedPipeServerProcessId',[W.HANDLE,C.POINTER(W.ULONG)],W.BOOL)(e.handle,C.byref(pid)) or pid.value!=data['operator']['pid']:raise PermissionError('Wrong native report server')
            parent=n.process(pid.value)
            try:
                if n.observe(parent)!=data['operator']:raise PermissionError('Report parent creation changed')
            finally:n.close(parent)
            await write_frame(e,result)
        finally:
            if await e.close() is not True:raise PermissionError('Probe client cleanup unconfirmed')
    asyncio.run(send())

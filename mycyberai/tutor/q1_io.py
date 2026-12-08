"""Protected public Q1 metadata and bounded pipe access. No secret files."""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import os
from pathlib import Path
from uuid import uuid4
from .q1_native import api
from .host_custody_enrollment import STATE_ROOT,ACCOUNT_SID,CODE_ROOT,OPERATOR_SID
from .contracts import canonical

BOOTSTRAP=Path(STATE_ROOT)/'bootstrap'
LIVE=BOOTSTRAP/'q1-live.json'
CHANGE=BOOTSTRAP/'q1-change.json'
META_SDDL=f'O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{ACCOUNT_SID})'
ADMIN_SDDL='O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)'

def read_public(native,path,bound=2*1024*1024):
    p=Path(path);trusted=native.sec.system_writers()
    p.stat() # missing and access-denied are distinct, never collapsed
    for q in (p,*p.parents):
        if q.is_symlink() or q.is_junction():raise PermissionError('Q1 reparse metadata')
        native.sec.acl(q,trusted,ancestor=q in Path(STATE_ROOT).parents)
    h=native.sec.lock_file(p)
    try:
        if not 0<p.stat().st_size<=bound:raise PermissionError('Q1 public metadata bound')
        raw=p.read_bytes()
        if len(raw)>bound:raise PermissionError('Q1 public metadata changed')
        from .q1_documents import decode_document
        return decode_document(raw,limit=bound)
    finally:native.close(h)

def write_public(native,path,value,*,exclusive=False,account_read=True,operator_read=False):
    p=Path(path)
    if not p.is_relative_to(Path(STATE_ROOT)) or '..' in p.parts:raise PermissionError('Fixed Q1 state subtree required')
    # The one public denial marker lives in the deliberately T-writable
    # authority directory. It carries no enrollment or authority; all other
    # bootstrap metadata requires administrator-only writers throughout.
    denial_parent=False
    if p.parent==Path(STATE_ROOT)/'authority':
        from .protocol import uuid
        prefix='q1-access-fixture-'
        if not p.name.startswith(prefix) or p.suffix!='.json':raise PermissionError('Only public Q1 denial fixture in private subtree')
        run_id=p.name[len(prefix):-5];uuid(run_id)
        if value!={'scope':'PUBLIC_Q1_DENIAL_FIXTURE','run_id':run_id}:raise PermissionError('Public denial marker content only')
        denial_parent=True
    for q in (p.parent,*p.parent.parents):
        if q.is_symlink() or q.is_junction():raise PermissionError('Q1 state reparse')
        writers=native.sec.system_writers()|({ACCOUNT_SID} if denial_parent and q==p.parent else set())
        native.sec.acl(q,writers,ancestor=q in Path(STATE_ROOT).parents)
    raw=(canonical(value)+'\n').encode()
    if len(raw)>2*1024*1024:raise ValueError('Q1 metadata bound')
    target=p if exclusive else p.with_name(p.name+'.'+uuid4().hex+'.tmp')
    class SA(C.Structure):_fields_=[('size',W.DWORD),('descriptor',C.c_void_p),('inherit',W.BOOL)]
    descriptor=C.c_void_p();handle=None
    sddl=META_SDDL if account_read else ADMIN_SDDL
    if operator_read:sddl+=f'(A;;FR;;;{OPERATOR_SID})'
    if not api(native.a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',[W.LPCWSTR,W.DWORD,C.POINTER(C.c_void_p),C.c_void_p],W.BOOL)(sddl,1,C.byref(descriptor),None):raise C.WinError(C.get_last_error())
    try:
        sa=SA(C.sizeof(SA),descriptor,False)
        handle=api(native.k,'CreateFileW',[W.LPCWSTR,W.DWORD,W.DWORD,C.POINTER(SA),W.DWORD,W.DWORD,W.HANDLE],W.HANDLE)(str(target),0x40000000,0,C.byref(sa),1,0x80,None)
        if handle in (None,C.c_void_p(-1).value):handle=None;raise PermissionError('Q1 journal exists or secure create failed')
        n=W.DWORD();buffer=C.create_string_buffer(raw)
        if not api(native.k,'WriteFile',[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p],W.BOOL)(handle,buffer,len(raw),C.byref(n),None) or n.value!=len(raw):raise PermissionError('Q1 journal short write')
        if not api(native.k,'FlushFileBuffers',[W.HANDLE],W.BOOL)(handle):raise PermissionError('Q1 journal flush failed')
    finally:
        if handle:native.close(handle)
        native.sec.free(descriptor)
    if not exclusive:
        if not api(native.k,'MoveFileExW',[W.LPCWSTR,W.LPCWSTR,W.DWORD],W.BOOL)(str(target),str(p),1|8):raise C.WinError(C.get_last_error())

def validate_manifest(m):
    if (m.get('operator_sid')!=OPERATOR_SID or m.get('account_sid')!=ACCOUNT_SID
        or m.get('code_root')!=CODE_ROOT or m.get('state_root')!=STATE_ROOT
        or m.get('stage')!='H-SERIAL-CUSTODY-Q1' or m.get('operational_keys') is not False):
        raise PermissionError('Q1 manifest scope mismatch; sandbox1004 rejected')
    q=m.get('qualification',{})
    if q.get('enabled_by_default') is not False or q.get('maximum_seconds')!=60 or q.get('cleanup_grace_seconds')!=8:
        raise PermissionError('Exact disabled-by-default Q1 budget required')
    from pathlib import PureWindowsPath
    seen=set()
    if not 1<=len(m.get('payload_files',[]))<=5000:raise PermissionError('Q1 closure count bound')
    for row in m['payload_files']:
        rel=PureWindowsPath(row['relative'])
        if rel.is_absolute() or rel.drive or rel.root or '..' in rel.parts or ':' in str(rel):raise PermissionError('Q1 closure path escape')
        key=str(rel).casefold()
        if key in seen:raise PermissionError('Duplicate Q1 closure path')
        seen.add(key)
    return m

def seal_role(native,manifest,role):
    from deployment.teacher_candidate.windows_integrity import ProtectedClosure
    files={str(Path(CODE_ROOT)/x['relative']):x['sha256'] for x in manifest['payload_files']
           if x['relative'].replace('\\','/').startswith(('shared/',role+'/'))}
    if not files:raise PermissionError('Q1 role closure missing')
    closure=ProtectedClosure(files,native.sec,writers=native.sec.system_writers(),roots=(CODE_ROOT,))
    closure.seal();return closure

def open_pipe(native,name,guard):
    from .windows_pipe_bytes import OwnedWindowsPipe
    if name not in (r'\\.\pipe\MyCyberAI-TutorCustody-Control-v1',r'\\.\pipe\MyCyberAI-TutorProfile-Q1-v1'):
        prefix=r'\\.\pipe\MyCyberAI-Q1-Probe-'
        if not name.startswith(prefix):raise PermissionError('Fixed Q1 pipe only')
        from .protocol import uuid
        uuid(name[len(prefix):])
    end=native.tick()+2000
    while guard() and native.tick()<end:
        h=api(native.k,'CreateFileW',[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE],W.HANDLE)(name,0x00120183,0,None,3,0x40000000|0x00110000,None)
        if h not in (None,C.c_void_p(-1).value):return OwnedWindowsPipe(h,guard,enabled=True)
        if C.get_last_error() not in (2,231):raise C.WinError(C.get_last_error())
        # Only pre-launch connection failure is retried. No bytes sent yet.
        import time;time.sleep(.02)
    raise TimeoutError('Q1 pre-launch pipe deadline')

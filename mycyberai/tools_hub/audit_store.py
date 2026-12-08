"""Bounded local JSONL history, never an experimental-verification authority."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import stat
import threading
from contextlib import contextmanager
from .models import ToolsHubAuditRecord,EpistemicStatus
from pydantic import ValidationError
from mycyberai.release_engineering.rollback import RollbackManager

MAX_LOG=8_000_000
MAX_RECORD=64_000

def decode(raw):
    def unique(pairs):
        value={}
        for key,item in pairs:
            if key in value:raise ValueError('Duplicate JSON field')
            value[key]=item
        return value
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda value:(_ for _ in ()).throw(ValueError('Non-finite JSON')))

class AuditStore:
    def __init__(self,path):
        if '..' in Path(path).parts:raise ValueError('Audit traversal is forbidden')
        path=Path(os.path.abspath(path)) if not Path(path).is_absolute() else Path(path)
        if '..' in Path(path).parts or not path.name or ':' in path.name:raise ValueError('Direct configured audit filename required')
        self.path=path;self.root=path.parent;self.lock=threading.RLock()
        RollbackManager._no_links(self.root)
        if not self.root.is_dir():raise ValueError('Configured audit directory must already exist')
        self.identity=(self.root.stat().st_dev,self.root.stat().st_ino)

    @contextmanager
    def opened(self,write=False):
        handles=[];fd=None;stream=None;guard=None;locked=False
        try:
            RollbackManager._no_links(self.root)
            if os.name=='nt':
                from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
                guard=WindowsIntegrity()
                for directory in reversed([self.root,*self.root.parents]):
                    handle=guard.create_file(str(directory),0x80,3,None,3,0x02200000,None)
                    if handle in (None,ctypes.c_void_p(-1).value):raise PermissionError('Cannot pin audit directory')
                    handles.append(handle)
            elif os.name=='posix':
                parent=os.open(self.root.anchor,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);handles.append(parent)
                for part in self.root.parts[1:]:
                    parent=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent);handles.append(parent)
            else:raise PermissionError('Safe audit file handling unavailable')
            if (self.root.stat().st_dev,self.root.stat().st_ino)!=self.identity:raise PermissionError('Audit directory changed')
            if os.name=='posix':
                pinned=os.fstat(parent)
                if (pinned.st_dev,pinned.st_ino)!=self.identity:raise PermissionError('Pinned audit directory identity mismatch')
            if not write and not self.path.exists():yield None;return
            if self.path.exists():RollbackManager._no_links(self.path)
            if os.name=='nt':
                from ctypes import wintypes as W
                import msvcrt
                sd=ctypes.c_void_p()
                if write:
                    sid=guard.identity()['sid'];convert=guard.a.ConvertStringSecurityDescriptorToSecurityDescriptorW
                    convert.argtypes=[W.LPCWSTR,W.DWORD,ctypes.POINTER(ctypes.c_void_p),ctypes.c_void_p];convert.restype=W.BOOL
                    if not convert('O:'+sid+'D:P(A;;GA;;;'+sid+')(A;;GA;;;SY)(A;;GA;;;BA)',1,ctypes.byref(sd),None):raise PermissionError('Private audit descriptor unavailable')
                class Attributes(ctypes.Structure):_fields_=[('length',W.DWORD),('descriptor',ctypes.c_void_p),('inherit',W.BOOL)]
                attrs=Attributes(ctypes.sizeof(Attributes),sd,False)
                try:handle=guard.create_file(str(self.path),0xC0000000 if write else 0x80000000,3,ctypes.byref(attrs) if write else None,4 if write else 3,0x00200000,None)
                finally:
                    if sd:guard.free(sd)
                if handle in (None,ctypes.c_void_p(-1).value):raise PermissionError('Audit file unavailable')
                try:fd=msvcrt.open_osfhandle(handle,(os.O_RDWR if write else os.O_RDONLY)|os.O_BINARY)
                except BaseException:guard.close(handle);raise
                RollbackManager._no_links(self.path)
                if write:
                    from deployment.teacher_candidate.windows_integrity import TRUSTED
                    guard.acl(self.path,TRUSTED|{guard.identity()['sid']})
            else:
                flags=(os.O_RDWR|os.O_CREAT if write else os.O_RDONLY)|os.O_NOFOLLOW|os.O_NONBLOCK
                fd=os.open(self.path.name,flags,0o600,dir_fd=parent)
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise PermissionError('Audit must be a regular non-hardlinked file')
            if write and os.name=='posix' and (info.st_uid!=os.geteuid() or info.st_mode&0o077):raise PermissionError('Audit file is not private and owned')
            if info.st_size>MAX_LOG:raise ValueError('Audit size limit reached; preserve file for explicit archival')
            if os.name=='nt':
                os.lseek(fd,0,os.SEEK_SET);msvcrt.locking(fd,msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            locked=True;stream=os.fdopen(fd,'r+b' if write else 'rb');fd=None
            yield stream
        finally:
            try:
                if locked:
                    descriptor=stream.fileno() if stream else fd
                    if os.name=='nt':os.lseek(descriptor,0,os.SEEK_SET);msvcrt.locking(descriptor,msvcrt.LK_UNLCK,1)
                    else:fcntl.flock(descriptor,fcntl.LOCK_UN)
            finally:
                try:
                    if stream:stream.close()
                    elif fd is not None:os.close(fd)
                finally:
                    for handle in reversed(handles):
                        if os.name=='nt':guard.close(handle)
                        else:os.close(handle)

    def records(self,raw):
        if raw.count(b'\n')+raw.count(b'\r')>10000:raise ValueError('Audit line budget exceeded; original history preserved for deliberate archival')
        result=[]
        for index,line in enumerate(raw.splitlines(),1):
            if not line.strip():continue
            reason='Local audit content cannot authenticate execution or reviewer identity.'
            try:
                if len(line)>MAX_RECORD:raise ValueError('Record size limit')
                value=decode(line)
                record=ToolsHubAuditRecord.model_validate(value)
                claimed=record.epistemic_status.value
                effective=record.epistemic_status if claimed in ['SIMULATED_EXAMPLE','TEACHING_TEXT_ONLY'] else EpistemicStatus.UNVERIFIED
                # Every trust field is computed here, never loaded from file claims.
                record=record.model_copy(update=dict(epistemic_status=effective,claimed_epistemic_status=claimed,
                    verification_state='UNVERIFIED',verification_reason=reason,reviewer_authenticated=False,
                    provenance='UNTRUSTED_LOCAL_AUDIT_FILE',source_line=index,source_sha256=hashlib.sha256(line).hexdigest()))
            except (ValueError,TypeError,UnicodeError,ValidationError,RecursionError) as error:
                record=ToolsHubAuditRecord(audit_id='invalid-line-'+str(index),timestamp='UNKNOWN',tool_id='UNKNOWN',action='INVALID_LOCAL_RECORD',epistemic_status=EpistemicStatus.UNVERIFIED,command='',operator='UNATTRIBUTED',notes='Original malformed bytes preserved in configured audit file.',verification_reason='Malformed record: '+type(error).__name__,source_line=index,source_sha256=hashlib.sha256(line).hexdigest())
            result.append(record)
        counts={}
        for r in result:counts[r.audit_id]=counts.get(r.audit_id,0)+1
        for r in result:
            if counts[r.audit_id]>1:r.verification_reason+=' Duplicate/replayed audit identifier; no verification accepted.'
        return result

    def history(self,tool_id=None,limit=50):
        if type(limit) is not int or not 1<=limit<=200:raise ValueError('History limit must be 1..200')
        with self.lock,self.opened() as stream:
            if stream is None:return []
            raw=stream.read(MAX_LOG+1)
            if len(raw)>MAX_LOG:raise ValueError('Audit size limit exceeded')
            records=self.records(raw)
            return [r for r in records if tool_id is None or r.tool_id==tool_id or r.action=='INVALID_LOCAL_RECORD'][-limit:]

    def append(self,record):
        if record.epistemic_status not in [EpistemicStatus.SIMULATED_EXAMPLE,EpistemicStatus.TEACHING_TEXT_ONLY]:raise PermissionError('Experimental/observed verification is unavailable: no authenticated independent evidence verifier is configured')
        if record.reviewer_authenticated or record.verification_state!='UNVERIFIED':raise PermissionError('Local labels or caller trust fields cannot authorize verification')
        encoded=(record.model_dump_json()+'\n').encode()
        if len(encoded)>MAX_RECORD:raise ValueError('Audit record exceeds limit')
        with self.lock,self.opened(write=True) as stream:
            raw=stream.read(MAX_LOG+1)
            if len(raw)+len(encoded)>MAX_LOG:raise ValueError('Audit budget exceeded')
            records=self.records(raw)
            if any(r.action=='INVALID_LOCAL_RECORD' for r in records):raise ValueError('Malformed history preserved; repair/archive deliberately before appending')
            if any(r.audit_id==record.audit_id for r in records):raise PermissionError('Duplicate/replayed audit identifier')
            if raw and not raw.endswith(b'\n'):raise ValueError('Interrupted audit tail preserved; explicit recovery required')
            stream.seek(0,os.SEEK_END);written=stream.write(encoded)
            if written!=len(encoded):raise OSError('Incomplete audit append; history requires review')
            stream.flush();os.fsync(stream.fileno())

"""Disabled native pinned-enrollment reader; no installation or activation.

Holds no-write/no-delete file locks until explicit release. Only the compiled
enrollment path is accepted; input JSON cannot select factories or executables.
"""
import hashlib
import os
from pathlib import Path
from .host_custody_enrollment import PROFILE_PATH,STATE_ROOT
from .protocol import hex_value

class WindowsEnrollmentReader:
    def __init__(self,approved_digest,*,enabled=False):
        hex_value(approved_digest)
        self.digest=approved_digest;self.enabled=enabled;self.closure=None;self.raw=None;self.closed=False

    def __call__(self,path):
        if not self.enabled or os.name!='nt' or self.closed or path!=PROFILE_PATH:
            raise PermissionError('Native enrollment reader disabled/path rejected')
        if self.raw is not None:
            self.closure.check();return self.raw
        from deployment.teacher_candidate.windows_integrity import WindowsIntegrity,ProtectedClosure
        security=WindowsIntegrity();p=Path(PROFILE_PATH)
        closure=ProtectedClosure({str(p):self.digest},security,writers=security.system_writers(),roots=(STATE_ROOT,))
        try:
            if not p.is_file() or p.stat().st_size>32768:raise PermissionError('Enrollment file bound')
            closure.seal()
            raw=p.read_bytes()
            if len(raw)>32768 or hashlib.sha256(raw).hexdigest()!=self.digest:raise PermissionError('Enrollment changed after lock')
            self.raw=raw;self.closure=closure;return raw
        except BaseException:closure.release();raise

    def close(self):
        self.closed=True;self.raw=None
        if self.closure is not None:self.closure.release();self.closure=None

"""Offline direct-WMI ownership/provenance specification. No Windows APIs."""
S_OK=0
S_FALSE=1
WBEM_S_TIMEDOUT=0x40004
RPC_E_CHANGED_MODE=0x80010106


class ApartmentLedger:
    def __init__(self,thread):self.thread=thread;self.initialized=False;self.resources=[];self.closed=False
    def initialize(self,hr):
        if self.initialized or self.closed:raise PermissionError('Repeated initialization')
        if type(hr) is not int or hr not in (S_OK,S_FALSE):raise PermissionError('COM initialization failed; no uninitialize owed')
        self.initialized=True
    def acquire(self,kind,identifier):
        if not self.initialized or self.closed or any(i==identifier for _,i in self.resources):raise PermissionError('Invalid ownership')
        if kind not in ('interface','variant','input_bstr','argv','process'):raise PermissionError('Unknown resource')
        self.resources.append((kind,identifier))
    def cleanup(self,backend,thread):
        if thread!=self.thread:raise PermissionError('Wrong apartment; do not release here')
        if self.closed:raise PermissionError('No double cleanup')
        errors=[]
        for kind,identifier in reversed(self.resources):
            try:
                if backend.release(kind,identifier) is not True:errors.append((kind,identifier))
            except BaseException:errors.append((kind,identifier))
        if self.initialized:
            try:
                if backend.uninitialize() is not True:errors.append(('apartment','uninitialize'))
            except BaseException:errors.append(('apartment','uninitialize'))
        self.closed=True
        return {'attempted':True,'state':'FAILED' if errors else 'SUCCESSFUL','errors':errors}


def enumeration_status(hr,returned_count,total_rows):
    if (type(hr) is not int or type(returned_count) is not int or not 0<=returned_count<=2
        or type(total_rows) is not int or not 0<=total_rows<=1 or returned_count>total_rows):
        raise PermissionError('Ambiguous/invalid row count')
    if hr==WBEM_S_TIMEDOUT:raise TimeoutError('Partial enumeration is not complete')
    if hr==S_FALSE:return 'COMPLETE'
    if hr==S_OK:return 'MORE_REQUIRED'
    raise PermissionError('WMI query error')


def bind(expected,backend,*,enumeration_complete,cleanup_success,elapsed,contract_approved=False):
    """Parser gets exact immutable BSTR copy; no independently supplied argv.

    backend is an offline double, never a native evidence source in this module.
    Retains original three-second result-acceptance window for offline modeling.
    The withdrawn 130-second proposal is not an accepted model contract.
    """
    if backend.evidence_kind!='OFFLINE_DOUBLE_ONLY':raise PermissionError('Offline specification only')
    if not contract_approved:raise PermissionError('Proposed diagnostic timing not approved')
    if (enumeration_complete is not True or cleanup_success is not True
        or type(elapsed) not in (int,float) or not 0<=elapsed<=3):
        raise PermissionError('Incomplete/late evidence')
    before=backend.identity()
    for key in ('pid','start_filetime','image'):
        if before.get(key)!=expected[key]:raise PermissionError('Held identity mismatch')
    if before.get('alive') is not True:raise PermissionError('Exited')
    row=backend.row()
    if row.get('pid')!=expected['pid']:raise PermissionError('Wrong WMI row')
    # Native adapter must normalize timestamp into a microsecond interval;
    # FILETIME has 100ns precision, so never round it into invented equality.
    low=row.get('creation_filetime_floor')
    if type(low) is not int or not low<=expected['start_filetime']<low+10:
        raise PermissionError('Missing/conflicting WMI creation timestamp')
    if row.get('image')!=expected['image']:raise PermissionError('Missing/conflicting WMI image')
    command=row.get('command_line')
    if type(command) is not str or not command or '\x00' in command:raise PermissionError('Invalid BSTR copy')
    try:units=len(command.encode('utf-16-le'))//2
    except UnicodeEncodeError:raise PermissionError('Invalid UTF16 BSTR copy')
    if units>32768:raise PermissionError('BSTR code-unit bound')
    argv=backend.parse_exact(command)
    from pathlib import PureWindowsPath as P
    if type(argv) is not list or not argv or P(argv[0])!=P(expected['image']):raise PermissionError('Wrong parsed image')
    vmx=[a for a in argv[1:] if type(a) is str and a.lower().endswith('.vmx')]
    if len(vmx)!=1 or P(vmx[0])!=P(expected['vmx']):raise PermissionError('Wrong/ambiguous parsed VMX')
    hashes=backend.hashes()
    if any(hashes.get(k)!=expected[k] for k in ('vmx_sha256','image_sha256')):raise PermissionError('Hash drift')
    # After parsing/hashing and before any positive model result.
    if backend.identity()!=before:raise PermissionError('Final PID/start/image/liveness mismatch')
    final_elapsed=backend.elapsed()
    if type(final_elapsed) not in (int,float) or not 0<=final_elapsed<=3:
        raise PermissionError('Late final validation')
    return {'scope':'OFFLINE_DIRECT_WMI_CONTRACT','validated':True,'native_execution_authorized':False}

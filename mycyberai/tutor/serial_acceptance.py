"""Pure acceptance/binding rules. These validate evidence, never manufacture it."""
from pathlib import PureWindowsPath
from uuid import UUID

VMX=r'C:\Users\Example\Documents\Virtual Machines\MyCyberAI-Kali-Lab\MyCyberAI-Kali-Lab.vmx'
IMAGE=r'C:\Program Files (x86)\VMware\VMware Workstation\x64\vmware-vmx.exe'

def validate_expected_binding(expected):
    required={'pid','start_filetime','image','vmx','vmx_sha256','image_sha256'}
    if set(expected)!=required:raise PermissionError('Exact approved VM binding required')
    for k in ('pid','start_filetime'):
        if type(expected[k]) is not int or expected[k]<=0:raise PermissionError('Unresolved process binding')
    for k in ('image_sha256','vmx_sha256'):
        if len(expected[k])!=64 or any(c not in '0123456789abcdef' for c in expected[k]):raise PermissionError('Unresolved digest')
    if PureWindowsPath(expected['vmx'])!=PureWindowsPath(VMX) or PureWindowsPath(expected['image'])!=PureWindowsPath(IMAGE):raise PermissionError('Wrong approved VM scope')
    return True

def verify_vm_process(expected,observed):
    validate_expected_binding(expected)
    required=set(expected)
    if any(observed.get(k)!=expected[k] for k in required):raise PermissionError('VM PID/start/image/config drift')
    argv=observed.get('argv')
    if type(argv) is not list or not argv or PureWindowsPath(argv[0])!=PureWindowsPath(IMAGE):raise PermissionError('Native command line unavailable')
    candidates=[a for a in argv[1:] if type(a) is str and a.lower().endswith('.vmx')]
    if len(candidates)!=1 or PureWindowsPath(candidates[0])!=PureWindowsPath(VMX):raise PermissionError('Process is not exact approved VM')
    if observed.get('alive') is not True:raise PermissionError('VM process exited')
    return True

def cleanup_state(required=False):
    return {'required':required,'attempted':False,'state':'UNVERIFIED'}

def finish_cleanup(record,success):
    record.update(attempted=True,state='SUCCESSFUL' if success is True else 'FAILED')

def verify_serial_receipts(host,guest,parent,run_id):
    UUID(run_id)
    for record in (host,guest,parent):
        if not isinstance(record,dict) or record.get('run_id')!=run_id:raise PermissionError('Missing/stale receipt')
    if host.get('passed') is not True or guest.get('passed') is not True:raise PermissionError('Communication/cleanup failed')
    if parent.get('OwnedProbeExited') is not True or type(parent.get('ExitCode')) is not int or parent['ExitCode']!=0 or parent.get('OwnedProcessObjectDisposed') is not True or parent.get('ObservationErrors')!=[] or parent.get('DeadlineOverrun') is not False:raise PermissionError('Parent observation unconfirmed')
    required_groups=(('pipe','vm_process_handle'),('endpoint','uart_restore','uart_fd'))
    for record,names in zip((host,guest),required_groups):
        details=record.get('cleanup_details')
        if not isinstance(details,dict) or set(details)!=set(names):raise PermissionError('Cleanup evidence missing')
        if any(r.get('required') is not True or r.get('attempted') is not True or r.get('state')!='SUCCESSFUL' for r in details.values()):raise PermissionError('Cleanup not verified')
        duration=record.get('communication_seconds')
        if type(duration) not in (int,float) or not 0<=duration<=30:raise PermissionError('Communication deadline unverified')
    if host.get('guest_execution_accepted') is not False:raise PermissionError('Public probe is not executor acceptance')
    return True

def verify_q1_evidence(report,run_id,*,allow_activation=False):
    if not allow_activation:raise PermissionError('Separate host qualification authorization required')
    if report.get('run_id')!=run_id or report.get('evidence_kind')!='ACTUAL_WINDOWS_HOST_Q1' or report.get('passed') is not True:raise PermissionError('Native host qualification not accepted')
    events=report.get('events',[])
    if 'watchdog_armed' not in events or 'candidate_started' not in events or events.index('watchdog_armed')>events.index('candidate_started'):raise PermissionError('Watchdog not armed before activation')
    cleanup=report.get('cleanup',{})
    if cleanup.get('cleanup_deadline_exceeded') or cleanup.get('uncertainty') or any(cleanup.get(k) is not True for k in ('workers_exited','job_empty','profile_unloaded','account_disabled','service_disabled','handles_closed')):raise PermissionError('Host cleanup unconfirmed')
    return True

def verify_token_profile_component(report,run_id):
    if report.get('scope')!='TOKEN_PROFILE_COMPONENT' or report.get('run_id')!=run_id or report.get('evidence_kind')!='ACTUAL_WINDOWS_HOST_COMPONENT':raise PermissionError('Native component evidence missing')
    if report.get('token_descriptor_changed') is not False or report.get('security_write_requested') is not False:raise PermissionError('Token security mutation outside scope')
    if report.get('query_mask')!=8 or report.get('profile_mask')!=14:raise PermissionError('Unreviewed token access')
    owner=report.get('lease_owner_start_identity')
    if type(owner) is not int or owner<=0 or report.get('unload_owner_start_identity')!=owner:raise PermissionError('Profile lease ownership unverified')
    for k in ('query_succeeded','duplicate_denied_for_filtered_operator','owned_profile_loaded','owned_profile_unloaded','failure_cleanup_verified','cancel_cleanup_verified','expiry_cleanup_verified'):
        if report.get(k) is not True:raise PermissionError('Native component case incomplete: '+k)
    return True

"""Pure validation model for direct WMI typed rows; no COM/native backend."""
from pathlib import PureWindowsPath


def validate_snapshot(expected,before,rows,after,argv,*,query_complete,
                      resources_released,deadline_met):
    if query_complete is not True or resources_released is not True or deadline_met is not True:
        raise PermissionError('Incomplete/late query or cleanup')
    if before!=after or before.get('alive') is not True:
        raise PermissionError('Held identity changed')
    for key in ('pid','start_filetime','image'):
        if before.get(key)!=expected[key]:raise PermissionError('Stale held process')
    if type(rows) is not list or len(rows)!=1:raise PermissionError('Missing/ambiguous process row')
    row=rows[0]
    if row.get('pid')!=expected['pid'] or row.get('command_line') is None:
        raise PermissionError('Row not bound or command line unavailable')
    command=row['command_line']
    if type(command) is not str or not 0<len(command)<=32768 or '\x00' in command:
        raise PermissionError('Invalid typed command line')
    # argv must be produced by CommandLineToArgvW in future native integration.
    # The pure model cannot prove provenance of caller-supplied argv.
    if type(argv) is not list or not argv or PureWindowsPath(argv[0])!=PureWindowsPath(expected['image']):
        raise PermissionError('Wrong executable argument')
    vmx=[x for x in argv[1:] if type(x) is str and x.lower().endswith('.vmx')]
    if len(vmx)!=1 or PureWindowsPath(vmx[0])!=PureWindowsPath(expected['vmx']):
        raise PermissionError('Wrong/ambiguous VMX')
    for key in ('vmx_sha256','image_sha256'):
        if row.get(key)!=expected[key]:raise PermissionError('Hash drift')
    return {'scope':'OFFLINE_DIRECT_WMI_MODEL','validated':True,'native_authorization':False}

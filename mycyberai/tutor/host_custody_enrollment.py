"""Pinned metadata enrollment only. No installation, credentials or activation."""
import hashlib
from .sid_configuration import configured_account_sid as _configured_sid
from pathlib import PureWindowsPath
from .protocol import decode,exact,hex_value,uuid

PROFILE_PATH=r'C:\Program Files\MyCyberAI-TutorCandidate-State\enrollment.json'
CODE_ROOT=r'C:\Program Files\MyCyberAI-TutorCandidate'
STATE_ROOT=r'C:\Program Files\MyCyberAI-TutorCandidate-State'
SERVICE='MyCyberAI-TutorCustody'
ACCOUNT_SID=_configured_sid('MYCYBERAI_TEACHER_SID','S-1-5-21-0000000001-0000000001-0000000001-1007')
OPERATOR_SID=_configured_sid('MYCYBERAI_OPERATOR_SID','S-1-5-21-0000000001-0000000001-0000000001-1001')


def validate_enrollment(profile):
    exact(profile,{'version','stage','service_name','account_sid','operator_sid','code_root','state_root',
                   'boot_id','runtime_digest','roles','key_mode','qualification_seconds'})
    if (type(profile['version']) is not int or profile['version']!=1 or profile['stage']!='H-SERIAL-CUSTODY-Q1'
        or profile['service_name']!=SERVICE or profile['account_sid']!=ACCOUNT_SID
        or profile['code_root']!=CODE_ROOT or profile['state_root']!=STATE_ROOT
        or profile['key_mode']!='DISPOSABLE_ONLY' or type(profile['qualification_seconds']) is not int
        or profile['qualification_seconds']!=60):raise PermissionError('Unreviewed host enrollment scope')
    import re
    if profile['operator_sid']!=OPERATOR_SID:raise PermissionError('Exact reconciled operator SID required; sandbox SID is not operator')
    uuid(profile['boot_id']);hex_value(profile['runtime_digest'])
    exact(profile['roles'],{'operator','app','transport','recovery'})
    for role,binding in profile['roles'].items():
        exact(binding,{'sid','image','runtime_digest'})
        if (binding['sid']!=profile['operator_sid']
            or PureWindowsPath(binding['image'])!=PureWindowsPath(CODE_ROOT)/role/'python.exe'):
            raise PermissionError('Unreviewed host role image/SID')
        hex_value(binding['runtime_digest'])
    return profile


def load_enrollment(read_locked_metadata,expected_digest,*,enabled=False):
    if not enabled or read_locked_metadata is None:raise PermissionError('Protected enrollment loader disabled')
    hex_value(expected_digest)
    # Native reader must retain read locks and verify actual owner/DACL/ancestors;
    # it is a protected compiled capability, not a path supplied by a caller.
    raw=read_locked_metadata(PROFILE_PATH)
    if type(raw) is not bytes or len(raw)>32768 or hashlib.sha256(raw).hexdigest()!=expected_digest:
        raise PermissionError('Protected host enrollment changed')
    return validate_enrollment(decode(raw))

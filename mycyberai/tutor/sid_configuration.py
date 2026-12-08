"""SID syntax for trusted local launch configuration, not identity authorization.

Only a trusted local launcher may set MYCYBERAI_OPERATOR_SID / MYCYBERAI_TEACHER_SID
before import. Never populate these from models, RPC, requests or enrollment data.
A valid SID is not role proof: callers still require exact configured SID equality
and existing native identity, elevation, ACL, path and binding checks. Placeholder
defaults support offline tests only; they do not enroll or authorize a real account.
"""
import os
import re

# Account SIDs: revision 1, NT authority 5, domain/account subauthority 21,
# exactly three unsigned 32-bit domain components and one unsigned 32-bit RID.
_ACCOUNT_SID = re.compile(r"S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}")


def configured_account_sid(name, default):
    value = os.environ.get(name, default)
    if (type(value) is not str or _ACCOUNT_SID.fullmatch(value) is None
            or any(int(part) > 0xffffffff for part in value.split('-')[4:])):
        raise PermissionError('Invalid configured SID')
    # Do not normalize: authorization compares the exact reviewed value.
    return value

"""Offline decision rules, not COM initialization or diagnostic execution."""
RPC_E_TOO_LATE=0x80010119


def initialization_policy(*,standalone,init_hr,security_hr):
    # Hosted-process check is an admission gate BEFORE CoInitializeEx; HRESULT
    # arguments are offline fixtures, not observations of already executed calls.
    owed=type(init_hr) is int and init_hr in (0,1)
    if standalone is not True:return dict(proceed=False,uninitialize_owed=False,reason='HOSTED_PROCESS_FORBIDDEN')
    if not owed:return dict(proceed=False,uninitialize_owed=False,reason='APARTMENT_INIT_FAILED')
    if type(security_hr) is not int or security_hr!=0:
        return dict(proceed=False,uninitialize_owed=True,
                    reason='PREEXISTING_COM_SECURITY' if security_hr==RPC_E_TOO_LATE else 'SECURITY_INIT_FAILED')
    return dict(proceed=True,uninitialize_owed=True,reason='OFFLINE_POLICY_MATCH_NOT_NATIVE_AUTHORIZATION')


def timing_decision(enum_seconds,cleanup_seconds,*,hard_deadline_required=True):
    for t in (enum_seconds,cleanup_seconds):
        if type(t) not in (int,float) or not 0<=t<float('inf'):raise ValueError('Invalid elapsed time')
    return dict(enumeration_target_met=enum_seconds<=3,cleanup_target_met=cleanup_seconds<=5,
                hard_deadline_guaranteed=False,
                native_implementation_go=False,
                mode='NO_GO_HARD_DEADLINE' if hard_deadline_required else 'ADVISORY_DESIGN_REQUIRES_EXPLICIT_APPROVAL')


def freshness_decision(expected,before,after,*,age_seconds):
    if type(age_seconds) not in (int,float) or not 0<=age_seconds<float('inf'):
        raise ValueError('Invalid age')
    valid=(type(expected) is dict and type(before) is dict and type(after) is dict
           and all(type(expected.get(k)) is int and expected[k]>0 for k in ('pid','start_filetime'))
           and type(expected.get('image')) is str and bool(expected['image'])
           and all(type(before.get(k)) is int and before[k]>0 for k in ('pid','start_filetime'))
           and type(before.get('image')) is str and bool(before['image']))
    identity_ok=(valid and before==after and before.get('alive') is True
                 and all(before.get(k)==expected.get(k) for k in ('pid','start_filetime','image')))
    return dict(snapshot_identity_consistent=identity_ok,
                saved_evidence_authorizes_live_use=False,
                limit_130_seconds_justified=False,
                downstream_revalidation_required=True)

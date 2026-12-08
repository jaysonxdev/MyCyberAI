"""Offline broker/supervisor protocol model, deliberately no native backend.

Cannot mint tokens, start processes, impersonate, load profiles or kill workers.
The model rejects unsafe admission and preserves uncertainty after owner loss.
"""
from uuid import UUID


def admit_fixture(approval, observed):
    UUID(approval['run_id'])
    for key in ('sid','account','machine_sid','worker_start','token_id'):
        if not approval.get(key) or approval[key]!=observed.get(key):
            raise PermissionError('Exact fixture identity missing: '+key)
    sid=approval['sid'];machine=approval['machine_sid']
    if not sid.startswith(machine+'-') or sid.rsplit('-',1)[-1] in ('500','501','1001','1007'):
        raise PermissionError('Production/system/operator identity excluded')
    if not approval['account'].startswith('Q1Fixture_'):
        raise PermissionError('Dedicated fixture required')
    for key in ('profile_exists','hive_present','production_identity','service_activation',
                'privilege_adjusted','security_changed','impersonating'):
        if observed.get(key) is not False:raise PermissionError('Unsafe/unknown fixture: '+key)
    if observed.get('token_access')!=14 or observed.get('token_type')!='primary':
        raise PermissionError('Unreviewed token access/type')
    # This proof must originate in a future reviewed native broker, not this model.
    if observed.get('evidence_kind')!='OFFLINE_DOUBLE_ONLY':
        raise PermissionError('Native admission path not implemented')
    return True


def supervision_result(run_id, expected_start, observation):
    """Pure classification. Termination is never proof of profile unload."""
    UUID(run_id)
    result=dict(run_id=run_id,evidence_kind='OFFLINE_DOUBLE_ONLY',passed=False,
                process_exit='UNVERIFIED',profile_release='UNVERIFIED',
                supervisor_state='UNVERIFIED',native_authorization=False)
    if observation.get('supervisor_failed'):
        result['supervisor_state']='FAILED';return result
    result['supervisor_state']='SUCCESSFUL'
    if observation.get('worker_start')!=expected_start:return result
    if observation.get('exit_verified') is True:result['process_exit']='SUCCESSFUL'
    receipt=observation.get('receipt')
    if not isinstance(receipt,dict) or receipt.get('run_id')!=run_id:return result
    if receipt.get('owner_start')!=expected_start:return result
    cleanup=receipt.get('cleanup',{})
    if all(cleanup.get(k) is True for k in ('unloaded','hive_absent','token_closed')):
        result['profile_release']='SUCCESSFUL'
    if observation.get('crashed') or observation.get('timed_out') or observation.get('terminated'):
        # Owner-loss recovery never gets accepted by a child receipt alone.
        result['profile_release']='UNVERIFIED';return result
    result['passed']=(result['process_exit']=='SUCCESSFUL' and result['profile_release']=='SUCCESSFUL')
    return result

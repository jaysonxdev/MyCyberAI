"""Owned-lease component runner. No service, account or security mutation APIs.

Native adapter must supply a separately provisioned disposable identity. Offline
doubles exercise this same state machine; they never count as native evidence.
"""
import json
import os
import time
from pathlib import Path
from uuid import UUID


def durable(path, value):
    with Path(path).open('x', encoding='utf-8') as f:
        json.dump(value, f, sort_keys=True); f.flush(); os.fsync(f.fileno())


def run_case(adapter, directory, run_id, mode, *, clock=time.monotonic,
             active_seconds=2, cleanup_seconds=8):
    UUID(run_id)
    if mode not in ('normal', 'failure', 'cancel', 'expiry'):
        raise PermissionError('Unreviewed case')
    if not 0 < active_seconds <= 2 or cleanup_seconds != 8:
        raise PermissionError('Unreviewed bounds')
    root = Path(directory); root.mkdir(exist_ok=False)
    durable(root/'RESERVED.json', {'run_id':run_id, 'mode':mode})
    report = dict(scope='OWNED_PROFILE_CLEANUP_COMPONENT', run_id=run_id,
                  mode=mode, evidence_kind=adapter.evidence_kind, passed=False,
                  service_activation=False, security_write_requested=False,
                  cleanup={k:dict(attempted=False,state='UNVERIFIED')
                           for k in ('unload','profile_absent','token_close')})
    if adapter.evidence_kind != 'OFFLINE_DOUBLE_ONLY':
        raise PermissionError('Native broker/supervisor not accepted; offline doubles only')
    token = lease = None; owner = None; failure = None; injected=False
    try:
        owner = adapter.identity()
        adapter.precheck()  # exact disposable SID, absent hive/profile, rights
        token = adapter.acquire_token(0xe)
        durable(root/'BEFORE_LOAD.json', {'run_id':run_id,'owner':owner})
        lease = adapter.load(token)  # only the actual returned hProfile is owned
        if not lease: raise PermissionError('No native lease returned')
        durable(root/'LOADED.json', {'run_id':run_id,'owner':owner})
        end = clock()+active_seconds
        if mode == 'failure':
            injected=True
            raise RuntimeError('INJECTED_AFTER_LOAD')
        if mode == 'cancel': report['termination_reason']='CANCELLED'
        elif mode == 'expiry':
            while clock()<end: adapter.wait(min(.01,max(0,end-clock())))
            report['termination_reason']='EXPIRED'
        else: report['termination_reason']='NORMAL_STOP'
    except BaseException as error:
        failure=type(error).__name__; report['failure']=failure
    finally:
        end=clock()+cleanup_seconds
        def step(name, fn):
            state=report['cleanup'][name];state['attempted']=True
            try:
                ok=fn() is True
                state['state']='SUCCESSFUL' if ok and clock()<=end else 'FAILED'
                if clock()>end:state['deadline_exceeded']=True
            except BaseException as error:
                state.update(state='FAILED',error=type(error).__name__)
        if lease is not None:
            # Original owner and token must survive; never reconstruct a lease.
            def unload():
                if adapter.identity()!=owner:raise PermissionError('Lease owner changed')
                return adapter.unload(token,lease)
            step('unload',unload)
        step('profile_absent',adapter.absent)
        if token is not None:step('token_close',lambda:adapter.close(token))
        report['cleanup_deadline_exceeded']=clock()>end
        expected_failure=injected and failure=='RuntimeError' and lease is not None
        report['passed']=(lease is not None and (failure is None or expected_failure)
                          and all(s['state']=='SUCCESSFUL' for s in report['cleanup'].values())
                          and not report['cleanup_deadline_exceeded'])
        durable(root/'FINAL.json',report)
    return report

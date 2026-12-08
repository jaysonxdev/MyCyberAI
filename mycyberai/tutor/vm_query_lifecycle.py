"""Offline-testable bounded query ownership protocol; no native backend.

Backend methods must be nonblocking or honor their explicit timeout. Until a
native backend proves that contract, this module cannot authorize collection.
"""
import hashlib
import json
import os
from pathlib import Path


def receipt(path,record):
    with Path(path).open('x',encoding='utf-8') as f:
        json.dump(record,f,sort_keys=True);f.flush();os.fsync(f.fileno())
    if json.loads(Path(path).read_text(encoding='utf-8'))!=record:
        raise OSError('Receipt readback mismatch')


def run(backend,path,clock,*,limit=262144):
    """Three-second capture and two-second cleanup budgets, not acceptance.

    read(stream) -> bytes, None (not ready), or b'' (EOF). Error is not EOF.
    dispose_process closes only the owned process handle; never implies exit.
    """
    if backend.evidence_kind!='OFFLINE_DOUBLE_ONLY':
        raise PermissionError('Native lifecycle backend not reviewed')
    if type(limit) is not int or not 1<=limit<=262144:
        raise ValueError('Invalid capture bound')
    record=dict(scope='OFFLINE_QUERY_LIFECYCLE',passed=False,status='NOT_STARTED',
                streams={},cleanup={},errors=[],receipt_verified=False)
    data={s:bytearray() for s in ('stdout','stderr')}
    for s in data:
        record['streams'][s]=dict(eof=False,read_error=False,bytes_observed=0,
                                  truncated=False,closed=False)
    process=None;code=None;start=clock();hashes={s:hashlib.sha256() for s in data}
    try:
        # Intent saved before any future backend launch; no overwrites.
        receipt(str(path)+'.intent',dict(scope=record['scope'],launch_attempted=True))
        process=backend.launch();record['status']='CAPTURING'
        while True:
            if clock()-start>=3:record['status']='QUERY_TIMEOUT';break
            for s in data:
                state=record['streams'][s]
                if state['eof']:continue
                try:
                    b=backend.read(process,s)
                    if b is None:continue
                    if type(b) is not bytes:raise TypeError('Reader contract')
                    if b==b'':state['eof']=True;continue
                    state['bytes_observed']+=len(b);hashes[s].update(b)
                    n=max(0,limit-len(data[s]));data[s].extend(b[:n])
                    if len(b)>n:state['truncated']=True;record['status']='TRUNCATED_OUTPUT'
                except BaseException as e:
                    state['read_error']=True;record['errors'].append('READ_'+s+':'+type(e).__name__)
                    record['status']='READER_FAILED'
            if record['status']!='CAPTURING':break
            code=backend.poll(process)
            # A read/poll may return after the acceptance window. Recheck at
            # the point of success, not just at the top of the loop.
            if clock()-start>=3:record['status']='QUERY_TIMEOUT';break
            if code is not None and (type(code) is not int or not 0<=code<=0xffffffff):
                record['status']='INVALID_EXIT_OBSERVATION';break
            if code is not None and all(x['eof'] for x in record['streams'].values()):
                record['status']='CAPTURED' if code==0 else 'QUERY_CRASHED_OR_FAILED';break
            backend.pause(.01)
    except BaseException as e:
        record['status']='LIFECYCLE_EXCEPTION';record['errors'].append(type(e).__name__)
    finally:
        end=clock()+2
        def step(name,fn):
            state=dict(attempted=True,state='UNVERIFIED');record['cleanup'][name]=state
            try:state['state']='SUCCESSFUL' if fn() is True and clock()<=end else 'FAILED'
            except BaseException as e:state.update(state='FAILED',error=type(e).__name__)
        if process is not None:
            # No failed observation is allowed to skip exit/pipe/dispose steps.
            def terminate_if_needed():
                observed=backend.poll(process)
                if observed is not None:
                    if type(observed) is not int or not 0<=observed<=0xffffffff:
                        raise ValueError('Invalid process exit observation')
                    return True
                return backend.terminate_owned(process) is True
            step('termination_or_already_exited',terminate_if_needed)
            step('exit_verified',lambda:backend.wait_owned(process,max(0,end-clock())) is True)
            for s in data:
                def close(s=s):
                    ok=backend.close_stream(process,s) is True
                    record['streams'][s]['closed']=ok;return ok
                step('close_'+s,close)
            step('dispose_process_handle',lambda:backend.dispose_process(process) is True)
        for s in data:
            state=record['streams'][s];state['sha256_observed']=hashes[s].hexdigest()
            state['bytes_retained']=len(data[s]);state['hash_complete']=state['eof'] and not state['read_error']
        record['cleanup_deadline_exceeded']=clock()>end
        record['passed']=(record['status']=='CAPTURED' and process is not None
                          and all(v['state']=='SUCCESSFUL' for v in record['cleanup'].values())
                          and not record['cleanup_deadline_exceeded'])
        # Persist pending verification, never a self-verifying claim. The
        # returned acknowledgment exists only after independent readback.
        saved={k:v for k,v in record.items() if k!='receipt_verified'}
        saved['receipt_verification']='REQUIRES_CALLER_READBACK'
        try:
            receipt(path,saved)
            record['receipt_verified']=True
        except BaseException:
            record.update(passed=False,receipt_verified=False,status='RECEIPT_UNVERIFIED')
    return bytes(data['stdout']),bytes(data['stderr']),record

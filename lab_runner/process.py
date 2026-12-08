"""Bounded process supervisor for the separate Linux helper, not FastAPI."""
import os
import selectors
import signal
import subprocess
import time

MAX_OUTPUT=1048576
TERM_SECONDS=.15
REAP_SECONDS=.4
GROUP_SECONDS=.2

class CleanupUnconfirmed(RuntimeError):
    """Ownership/termination uncertainty must never become a terminal success."""

def process_controls():
    if os.name!='posix' or not all(hasattr(os,n) for n in ('waitid','WNOWAIT','killpg')):
        raise CleanupUnconfirmed('Linux non-reaping observation required')
    if signal.getsignal(signal.SIGCHLD)!=signal.SIG_DFL:
        raise CleanupUnconfirmed('Unexpected child reaper')
    signal.signal(signal.SIGCHLD,signal.SIG_DFL)

def observe_child(process):
    if type(process.pid) is not int or process.pid<=0 or process.returncode is not None:
        raise CleanupUnconfirmed('Child ownership is not pinned')
    try:
        info=os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
    except (OSError,ChildProcessError) as exc:
        raise CleanupUnconfirmed('Cannot observe owned child') from exc
    if info is not None and info.si_pid!=process.pid:
        raise CleanupUnconfirmed('Unexpected observed identity')
    return info

def group_exists(pid):
    try:os.killpg(pid,0);return True
    except ProcessLookupError:return False

def limits(seconds):
    import resource
    import ctypes
    if ctypes.CDLL(None,use_errno=True).prctl(38,1,0,0,0)!=0:raise RuntimeError('no_new_privs could not be enforced')
    resource.setrlimit(resource.RLIMIT_CPU,(min(15,seconds),min(16,seconds+1)))
    resource.setrlimit(resource.RLIMIT_AS,(1024**3,1024**3))
    resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024**2,2*1024**2))
    resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
    resource.setrlimit(resource.RLIMIT_NPROC,(32,32))
    os.umask(0o077)

def kill_tree(process):
    # No poll/wait/communicate before group signals. The sole child waiter owns
    # an unreaped leader, including a zombie, until both destructive signals end.
    failure=None
    try:
        if os.name!='posix':raise CleanupUnconfirmed('Linux cleanup required')
        observe_child(process)
        try:os.killpg(process.pid,signal.SIGTERM)
        except ProcessLookupError:pass
        except OSError as exc:failure=exc
        try:time.sleep(TERM_SECONDS)
        finally:
            try:os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            except OSError as exc:failure=exc
        code=process.wait(timeout=REAP_SECONDS)
        if type(code) is not int or process.returncode!=code:
            raise CleanupUnconfirmed('Invalid reap result')
        end=time.monotonic()+GROUP_SECONDS
        while group_exists(process.pid):
            remaining=end-time.monotonic()
            if remaining<=0:raise CleanupUnconfirmed('Group still exists')
            time.sleep(min(.01,remaining))
    except BaseException as exc:failure=exc
    finally:
        for stream in (process.stdout,process.stderr):
            try:stream.close()
            except BaseException as exc:failure=exc
    if failure is not None:
        raise CleanupUnconfirmed('Process cleanup not confirmed') from failure

def execute_process(argv,deadline,emit,on_start=lambda p:None,should_cancel=lambda:False,fixture=False,before_spawn=lambda:None):
    if os.name!='posix' and not fixture:raise RuntimeError('Production runner requires Linux process groups/resource limits')
    started=time.time();budget=max(0,min(60,deadline-started));process=None;total=0;status='failed';output={'stdout':[],'stderr':[]}
    try:
        if budget<=0:raise TimeoutError('Deadline expired')
        if os.name=='posix':process_controls()
        kwargs={'stdin':subprocess.DEVNULL,'stdout':subprocess.PIPE,'stderr':subprocess.PIPE,
                'shell':False,'env':{'PATH':'/usr/bin:/bin','LC_ALL':'C','HOME':'/nonexistent'}}
        def prepare():
            limits(max(1,int(budget)))
            before_spawn() # Last check in the unprivileged child before exec, after resource setup.
            if time.time()>=deadline:raise TimeoutError('Deadline reached before exec')
        if os.name=='posix':kwargs.update(start_new_session=True,preexec_fn=prepare)
        else:before_spawn()
        process=subprocess.Popen(argv,**kwargs);on_start(process)
        budget=max(0,min(budget,deadline-time.time()))
        if budget<=0:raise TimeoutError('Deadline reached during pre-execution verification')
        emit({'type':'started','argv':argv,'started_at':started,'evidence_kind':'test_fixture' if fixture else 'real_execution'})
        if os.name!='posix':
            # Safe fixtures only. Real pipe streaming/process-group control is tested on Linux.
            try:out,err=process.communicate(timeout=budget)
            except subprocess.TimeoutExpired:status='timed_out';raise TimeoutError()
            for stream,data in (('stdout',out),('stderr',err)):
                total+=len(data)
                if total>MAX_OUTPUT:status='output_limit';raise ValueError('Output limit')
                text=data.decode('utf-8',errors='replace');output[stream].append(text)
                if text:emit({'type':'output','stream':stream,'content':text})
            status='completed' if process.returncode==0 else 'failed'
        else:
            with selectors.DefaultSelector() as selector:
                for stream in ('stdout','stderr'):
                    pipe=getattr(process,stream);os.set_blocking(pipe.fileno(),False);selector.register(pipe,selectors.EVENT_READ,stream)
                monotonic_end=time.monotonic()+budget
                while True:
                    if should_cancel():status='cancelled';break
                    if time.monotonic()>=monotonic_end:status='timed_out';break
                    # Closed pipes do not prove exit. Observe without reaping,
                    # keeping the group identity pinned for unconditional cleanup.
                    if not selector.get_map():
                        info=observe_child(process)
                        if info is not None:
                            status='completed' if info.si_code==os.CLD_EXITED and info.si_status==0 else 'failed'
                            break
                        time.sleep(min(.01,max(0,monotonic_end-time.monotonic())))
                        continue
                    events=selector.select(timeout=min(.2,max(0,monotonic_end-time.monotonic())))
                    emit({'type':'heartbeat','at':time.time()})
                    for key,_ in events:
                        chunk=os.read(key.fileobj.fileno(),16384)
                        if not chunk:selector.unregister(key.fileobj);continue
                        total+=len(chunk)
                        if total>MAX_OUTPUT:status='output_limit';break
                        value=chunk.decode('utf-8',errors='replace');output[key.data].append(value)
                        emit({'type':'output','stream':key.data,'content':value})
                    if status=='output_limit':break
    except (BrokenPipeError,KeyboardInterrupt):status='cancelled'
    except (TimeoutError,subprocess.TimeoutExpired):status='timed_out'
    except Exception:
        if status not in {'output_limit','cancelled'}:status='failed'
    finally:
        if process:
            if os.name=='posix':kill_tree(process)
            else:
                # Non-Linux mocked fixture compatibility only: no group claim.
                try:
                    if process.returncode is None:process.kill()
                    process.wait(timeout=REAP_SECONDS)
                finally:
                    process.stdout.close();process.stderr.close()
    return {'type':'result','status':status,'exit_code':process.returncode if process else None,
            'started_at':started,'ended_at':time.time(),'stdout':''.join(output['stdout']),'stderr':''.join(output['stderr']),
            'cleanup_confirmed':os.name=='posix' and process is not None,
            'evidence_kind':'test_fixture' if fixture else 'real_execution'}

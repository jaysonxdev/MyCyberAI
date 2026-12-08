"""Root systemd socket-activated verifier. One fixed read-only query; no commands from clients."""
import json
import os
from pathlib import Path
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from lab_runner.agent import load_policy
from lab_runner.containment import identity,verify_state,TABLE
from lab_runner.protocol import digest

NFT='/usr/sbin/nft'
QUERY_SECONDS=2
TERM_GRACE_SECONDS=.1
REAP_SECONDS=.4
GROUP_SETTLE_SECONDS=.2

class CleanupUnconfirmed(RuntimeError):
    """Never attest containment when child/group cleanup cannot be established."""

def process_controls():
    # No auto-reaping or concurrent waiters: retain our child PID until signals finish.
    if os.name!='posix' or not all(hasattr(os,n) for n in ('waitid','WNOWAIT','killpg')):
        raise RuntimeError('Linux child observation/process groups required')
    if signal.getsignal(signal.SIGCHLD)!=signal.SIG_DFL:
        raise RuntimeError('Unexpected child-reaping signal handler')
    # Reinstall the default disposition to clear inherited auto-reap sigaction flags.
    # This affects this single-request verifier only, never sshd/systemd configuration.
    signal.signal(signal.SIGCHLD,signal.SIG_DFL)

def observe_child(process):
    if type(process.pid) is not int or process.pid<=0 or process.returncode is not None:
        raise CleanupUnconfirmed('Child identity no longer pinned')
    try:info=os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
    except (ChildProcessError,OSError) as exc:
        raise CleanupUnconfirmed('Child ownership unavailable') from exc
    if info is not None and info.si_pid!=process.pid:
        raise CleanupUnconfirmed('Unexpected child observation')
    return info

def group_exists(pid):
    try:os.killpg(pid,0);return True
    except ProcessLookupError:return False

def cleanup_child(process):
    """TERM/KILL only our still-unreaped child's group; bounded reap/absence checks.

    A kernel-stuck child may survive SIGKILL. Report uncertainty instead of waiting
    forever or publishing an attestation. The systemd outer limit is unchanged.
    """
    failure=None
    try:
        observe_child(process) # WNOWAIT pins the leader PID before all group signals.
        try:os.killpg(process.pid,signal.SIGTERM)
        except ProcessLookupError:pass
        except OSError as exc:failure=exc
        try:time.sleep(TERM_GRACE_SECONDS)
        finally:
            # Always cover descendants, even when the leader exited after TERM.
            try:os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            except OSError as exc:failure=exc
        try:
            code=process.wait(timeout=REAP_SECONDS)
            if type(code) is not int or process.returncode!=code:
                raise CleanupUnconfirmed('Invalid reap result')
        except (subprocess.TimeoutExpired,ChildProcessError,OSError) as exc:
            raise CleanupUnconfirmed('Bounded reaping failed') from exc
        end=time.monotonic()+GROUP_SETTLE_SECONDS
        while group_exists(process.pid):
            remaining=end-time.monotonic()
            if remaining<=0:raise CleanupUnconfirmed('Process group remains')
            time.sleep(min(.01,remaining))
    except Exception as exc:failure=exc
    finally:
        for pipe in (process.stdout,process.stderr):
            try:pipe.close()
            except Exception as exc:failure=exc
    if failure is not None:raise CleanupUnconfirmed('Verifier cleanup not confirmed') from failure

def collect_nft(process,end):
    chunks=[];total=0
    with selectors.DefaultSelector() as selector:
        for pipe in (process.stdout,process.stderr):
            os.set_blocking(pipe.fileno(),False);selector.register(pipe,selectors.EVENT_READ)
        while True:
            remaining=end-time.monotonic()
            if remaining<=0:raise TimeoutError('nft query deadline')
            if not selector.get_map() and observe_child(process) is not None:break
            for key,_ in selector.select(min(.05,remaining)):
                block=os.read(key.fileobj.fileno(),8192)
                if not block:selector.unregister(key.fileobj);continue
                total+=len(block)
                if total>65536:raise ValueError('nft output limit')
                if key.fileobj is process.stdout:chunks.append(block)
    return b''.join(chunks)

def read_nft():
    process_controls()
    executable=Path(NFT).resolve(strict=True);info=executable.stat()
    if info.st_uid!=0 or info.st_mode&0o022 or not stat.S_ISREG(info.st_mode):raise ValueError('Untrusted nft executable')
    # Paths/argv/environment are fixed, no shell. Bound time and both streams.
    end=time.monotonic()+QUERY_SECONDS
    process=subprocess.Popen([NFT,'-j','-nn','list','table','inet',TABLE],stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,shell=False,close_fds=True,
        env={'PATH':'/usr/sbin:/usr/bin:/bin','LC_ALL':'C'},start_new_session=True)
    try:
        data=collect_nft(process,end)
    finally:
        cleanup_child(process) # Cleanup failure overrides all otherwise successful results.
    if process.returncode!=0:raise ValueError('Cannot read active containment')
    return json.loads(data)

def answer(request,peer_uid,peer_gid):
    if not isinstance(request,dict) or set(request)!={'operation','nonce','policy_hash'} or request['operation']!='check':raise ValueError('Check only')
    nonce=request['nonce']
    if not isinstance(nonce,str) or len(nonce)!=64 or any(c not in '0123456789abcdef' for c in nonce):raise ValueError('Invalid nonce')
    uid,gid=identity()
    if (peer_uid,peer_gid)!=(uid,gid):raise ValueError('Unauthorized caller')
    policy=load_policy()
    if request['policy_hash']!=digest(policy):raise ValueError('Approved policy changed')
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    rules_hash=verify_state(policy,read_nft(),uid,gid,boot)
    return {'ok':True,'nonce':nonce,'policy_hash':digest(policy),'uid':uid,'gid':gid,'boot_id':boot,'rules_hash':rules_hash}

def main():
    if os.getuid()!=0 or os.geteuid()!=0:return 1
    connection=socket.socket(fileno=os.dup(0));connection.settimeout(3)
    try:
        _,uid,gid=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        data=b''
        while chunk:=connection.recv(1024):
            data+=chunk
            if len(data)>2048:raise ValueError('Request limit')
        response=answer(json.loads(data),uid,gid)
    except Exception:response={'ok':False,'error':'Containment could not be verified'}
    try:connection.sendall(json.dumps(response).encode()+b'\n')
    finally:connection.close()
    return 0
if __name__=='__main__':sys.exit(main())

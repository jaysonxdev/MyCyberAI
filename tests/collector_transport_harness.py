"""TEST-ONLY mock transport harness. Never imported by production/CLI.

No real default spawn. Callers supply fixtures; this is not a live collector.
Deadline/cleanup code preserved from the preceding disabled candidate.
"""
import argparse
import asyncio
import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

PROTOCOL='mycyberai-readonly-v1'
HOST='192.168.236.131'
ACCOUNT='mycyberai_ro'
PIN='SHA256:REPLACE_WITH_YOUR_LAB_HOST_KEY_FINGERPRINT'
OPERATIONS={'diagnostics','inventory','package','document'}
DEADLINE=15.0
REAP_TIMEOUT=1.0
STDOUT_LIMIT=4096
STDERR_LIMIT=8192
REQUEST=b'{"operation":"diagnostics"}'

class Rejected(RuntimeError):
    pass

@dataclass(frozen=True)
class Config:
    ssh: Path
    key: Path
    known: Path

def validate_host_bytes(data):
    """Pure public-host-key parsing only; does not authorize mutable file use."""
    if not isinstance(data,bytes) or len(data)>16384:raise Rejected('host_file_limit')
    entries=[line.split() for line in data.decode('utf-8-sig').splitlines() if line.strip() and not line.lstrip().startswith('#')]
    if len(entries)!=1 or len(entries[0])!=3 or entries[0][:2]!=[HOST,'ssh-ed25519']:raise Rejected('host_file_rejected')
    try:blob=base64.b64decode(entries[0][2],validate=True)
    except ValueError:raise Rejected('host_file_rejected') from None
    expected_prefix=b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'
    if len(blob)!=51 or not blob.startswith(expected_prefix):raise Rejected('host_file_rejected')
    found='SHA256:'+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    if found!=PIN:raise Rejected('host_key_mismatch')

def arguments(c):
    options=['BatchMode=yes','IdentitiesOnly=yes','IdentityAgent=none','AddKeysToAgent=no','CertificateFile=none',
        'StrictHostKeyChecking=yes','UpdateHostKeys=no','HostKeyAlgorithms=ssh-ed25519',
        'GlobalKnownHostsFile=NUL','UserKnownHostsFile='+str(c.known),
        'PasswordAuthentication=no','KbdInteractiveAuthentication=no','PreferredAuthentications=publickey',
        'ForwardAgent=no','ForwardX11=no','ClearAllForwardings=yes','PermitLocalCommand=no',
        'ProxyCommand=none','ProxyJump=none','ControlMaster=no','ControlPath=none',
        'ConnectionAttempts=1','ConnectTimeout=5','ServerAliveInterval=2','ServerAliveCountMax=1','LogLevel=ERROR']
    args=[str(c.ssh),'-F','NUL','-T','-i',str(c.key),'-p','22']
    for value in options:args.extend(['-o',value])
    return args+['-l',ACCOUNT,HOST,PROTOCOL]

def pairs(items):
    result={}
    for key,value in items:
        if key in result:raise Rejected('duplicate_json_key')
        result[key]=value
    return result

def response(raw):
    try:value=json.loads(raw.decode('utf-8'),object_pairs_hook=pairs)
    except Rejected:raise
    except Exception:raise Rejected('malformed_response') from None
    if not isinstance(value,dict) or set(value)!={'protocol','read_only','uid','account','operations'}:raise Rejected('unexpected_schema')
    if value['protocol']!=PROTOCOL or value['account']!=ACCOUNT or value['read_only'] is not True:raise Rejected('unexpected_identity_or_protocol')
    if type(value['uid']) is not int or not 0<value['uid']<2**32:raise Rejected('invalid_uid')
    ops=value['operations']
    if not isinstance(ops,list) or any(type(v) is not str for v in ops) or len(ops)!=4 or set(ops)!=OPERATIONS:raise Rejected('unexpected_operations')
    return {'protocol':PROTOCOL,'account':ACCOUNT,'uid':value['uid'],'read_only':True,'supported_operations':sorted(OPERATIONS)}

async def bounded(stream,limit):
    result=bytearray()
    while True:
        chunk=await stream.read(min(1024,limit+1-len(result)))
        if not chunk:return bytes(result)
        result.extend(chunk)
        if len(result)>limit:raise Rejected('output_limit')

async def exchange(c,spawn=None):
    # Injectable mocked transport only while Windows binding is unavailable.
    if spawn is None:
        return {'status':'BLOCKED','error':'credential_binding_unavailable','cleanup_confirmed':False,'execution_enabled':False}
    end=time.monotonic()+DEADLINE
    process=None;tasks=[];failure=None;validated=None;cleanup_confirmed=False
    readers_clean=True;child_reaped=False
    try:
        async with asyncio.timeout(DEADLINE):
            # No shell, no inherited SSH agent/proxy configuration, no visible window.
            environment={k:os.environ[k] for k in ('SystemRoot','WINDIR','TEMP','TMP') if k in os.environ}
            process=await spawn(*arguments(c),stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,env=environment,creationflags=subprocess.CREATE_NO_WINDOW)
            if time.monotonic()>=end:raise TimeoutError()
            process.stdin.write(REQUEST);await process.stdin.drain();process.stdin.close()
            tasks=[asyncio.create_task(bounded(process.stdout,STDOUT_LIMIT)),asyncio.create_task(bounded(process.stderr,STDERR_LIMIT))]
            out,err=await asyncio.gather(*tasks)
            await process.wait()
            if process.returncode:raise Rejected('ssh_failed')
            # Raw stderr is never logged, rendered or included in a report.
            if err.strip():raise Rejected('unexpected_stderr')
            if time.monotonic()>=end:raise TimeoutError()
            validated=response(out)
    except TimeoutError:failure='timeout'
    except Rejected as exc:failure=str(exc)
    except (asyncio.CancelledError,KeyboardInterrupt):failure='interrupted'
    except Exception:failure='transport_failed'
    finally:
        for task in tasks:
            if not task.done():task.cancel()
        # Our bounded readers contain only cancellable stream.read calls.
        if tasks:
            try:
                async with asyncio.timeout(REAP_TIMEOUT):await asyncio.gather(*tasks,return_exceptions=True)
            except BaseException:
                readers_clean=False;failure='cleanup_unconfirmed'
        if process is not None:
            try:
                if process.returncode is None:process.kill()
                async with asyncio.timeout(REAP_TIMEOUT):await process.wait()
                child_reaped=type(process.returncode) is int
                cleanup_confirmed=readers_clean and child_reaped
            except BaseException:failure='cleanup_unconfirmed'
            if not cleanup_confirmed:failure='cleanup_unconfirmed'
        elif failure is not None:
            # Spawn cancellation can be ambiguous: never claim no child exists.
            cleanup_confirmed=False
    if failure is None and time.monotonic()>=end:failure='timeout'
    if failure=='cleanup_unconfirmed':cleanup_confirmed=False
    report={'collector':'gate-a-ro-diagnostics-v1','observed_at_utc':datetime.now(timezone.utc).isoformat(),
        'operation':'diagnostics','host':HOST,'status':'FAIL' if failure else 'PASS_DIAGNOSTICS_ONLY',
        'cleanup_confirmed':cleanup_confirmed,'child_reaped':child_reaped,'readers_clean':readers_clean,'gate_a_readiness':'UNVERIFIED','execution_enabled':False}
    if failure:report['error']=failure
    else:report['diagnostics']=validated
    return report


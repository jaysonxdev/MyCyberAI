"""Fresh root-verifier checks; no cached firewall stamps or runner capabilities."""
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import struct
import time
from lab_runner.protocol import digest

SOCKET='/run/mycyberai-lab-guard/check.sock'
TABLE='mycyberai_lab_acceptance'
PORT=8765

class ContainmentError(ValueError): pass

def match(left,right):return {'match':{'op':'==','left':left,'right':right}}
def profile(uid):
    owner=match({'meta':{'key':'skuid'}},uid)
    ipv4=match({'meta':{'key':'nfproto'}},2)
    tcp=match({'meta':{'key':'l4proto'}},6)
    return {'nftables':[
        {'table':{'family':'inet','name':TABLE}},
        {'chain':{'family':'inet','table':TABLE,'name':'output','type':'filter','hook':'output','prio':0,'policy':'accept'}},
        {'rule':{'family':'inet','table':TABLE,'chain':'output','expr':[owner,
            match({'meta':{'key':'oifname'}},'lo'),ipv4,
            match({'payload':{'protocol':'ip','field':'daddr'}},'127.0.0.1'),tcp,
            match({'payload':{'protocol':'tcp','field':'dport'}},PORT),{'counter':None},{'accept':None}]}},
        {'rule':{'family':'inet','table':TABLE,'chain':'output','expr':[owner,ipv4,
            match({'payload':{'protocol':'ip','field':'daddr'}},'192.168.236.1'),tcp,
            match({'payload':{'protocol':'tcp','field':'sport'}},22),
            match({'ct':{'key':'state'}},'established'),{'counter':None},{'accept':None}]}},
        {'rule':{'family':'inet','table':TABLE,'chain':'output','expr':[owner,{'counter':None},{'drop':None}]}}]}

def normalize(document):
    """Ignore only listing metadata, handles and counter values, never matches/verdicts."""
    if not isinstance(document,dict) or set(document)!={'nftables'}:raise ContainmentError('Invalid nftables response')
    result=[]
    for item in document['nftables']:
        if not isinstance(item,dict) or len(item)!=1:raise ContainmentError('Invalid nftables object')
        kind,value=next(iter(item.items()))
        if kind=='metainfo':continue
        if kind not in {'table','chain','rule'}:raise ContainmentError('Unexpected containment object')
        value=json.loads(json.dumps(value));value.pop('handle',None)
        if kind=='rule':
            for expression in value.get('expr',[]):
                if set(expression)=={'counter'}:
                    count=expression['counter']
                    if count is not None and (not isinstance(count,dict) or set(count)-{'packets','bytes'}):raise ContainmentError('Unexpected counter')
                    expression['counter']=None
                if 'match' in expression:
                    m=expression['match'];left=m.get('left');right=m.get('right')
                    # nft versions may print symbolic constants or singleton sets.
                    if left=={'meta':{'key':'nfproto'}} and right=='ipv4':m['right']=2
                    if left=={'meta':{'key':'l4proto'}} and right=='tcp':m['right']=6
                    if left=={'ct':{'key':'state'}} and right=={'set':['established']}:m['right']='established'
        result.append({kind:value})
    return {'nftables':result}

def identity():
    import pwd,grp
    user=pwd.getpwnam('mycyberai_lab');group=grp.getgrnam('mycyberai_lab')
    if user.pw_uid<=0 or group.gr_gid<=0 or user.pw_gid!=group.gr_gid:raise ContainmentError('Unexpected account mapping')
    return user.pw_uid,group.gr_gid

def policy_identity(policy,uid,gid,boot):
    expected={'profile':'loopback-v1','uid':uid,'gid':gid,'boot_id':boot}
    value=policy.get('containment')
    if value!=expected or type(value.get('uid')) is not int or type(value.get('gid')) is not int:
        raise ContainmentError('Containment identity, profile or approved boot mismatch')
    if not isinstance(boot,str) or len(boot)!=36:raise ContainmentError('Invalid boot identity')

def verify_state(policy,document,uid,gid,boot):
    policy_identity(policy,uid,gid,boot)
    actual=normalize(document)
    if actual!=profile(uid):raise ContainmentError('Active containment does not match fixed approved profile')
    return digest(actual)

def check(policy):
    uid,gid=identity();boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    policy_identity(policy,uid,gid,boot)
    if os.getuid()!=uid or os.geteuid()!=uid or os.getgid()!=gid or os.getegid()!=gid:raise ContainmentError('Wrong execution UID/GID')
    parent=Path(SOCKET).parent;info=parent.lstat();node=Path(SOCKET).lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:raise ContainmentError('Untrusted verifier directory')
    if not stat.S_ISSOCK(node.st_mode) or node.st_uid!=0 or node.st_gid!=gid or stat.S_IMODE(node.st_mode)!=0o660:
        raise ContainmentError('Untrusted verifier socket')
    nonce=secrets.token_hex(32);start=time.monotonic()
    request={'operation':'check','nonce':nonce,'policy_hash':digest(policy)}
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
        connection.settimeout(3);connection.connect(SOCKET)
        _,peer_uid,_=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if peer_uid!=0:raise ContainmentError('Verifier must be root-owned')
        connection.sendall(json.dumps(request).encode()+b'\n');connection.shutdown(socket.SHUT_WR)
        data=b''
        while chunk:=connection.recv(2048):
            data+=chunk
            if len(data)>4096:raise ContainmentError('Verifier response limit')
    response=json.loads(data)
    expected={'ok':True,'nonce':nonce,'policy_hash':digest(policy),'uid':uid,'gid':gid,'boot_id':boot,'rules_hash':digest(profile(uid))}
    if response!=expected or time.monotonic()-start>3:raise ContainmentError('Missing, stale or mismatched containment attestation')
    return response

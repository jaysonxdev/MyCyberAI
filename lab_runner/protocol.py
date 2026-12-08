"""Dependency-free validation shared by the app and isolated Linux runner."""
import hashlib
import ipaddress
import json
import math
import re

PROTOCOL='mycyberai-lab-v2'
KINDS=('host_discovery','tcp_ports')
def runner_identity(user,uid,euid,groups,effective_caps):
    if user!='mycyberai_lab' or uid<=0 or euid!=uid or effective_caps!=0:
        raise ValueError('A distinct unprivileged execution identity is required')
    if set(groups)&{'sudo','wheel','docker','disk','adm','lxd','libvirt','wireshark'}:
        raise ValueError('Privileged account groups are forbidden')
PRIVATE=tuple(ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8'))
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(value):return hashlib.sha256(canonical(value)).hexdigest()
def address(ip,network):
    host=ipaddress.IPv4Address(ip);scope=ipaddress.IPv4Network(network,strict=True)
    if scope.prefixlen<24 or not any(scope.subnet_of(n) for n in PRIVATE):raise ValueError('Only narrow private/loopback lab networks are allowed')
    if host not in scope or host.is_multicast or host.is_unspecified:raise ValueError('Target is outside the lab network')
    if scope.prefixlen<31 and host in (scope.network_address,scope.broadcast_address):raise ValueError('Network/broadcast targets are forbidden')
    return str(host),str(scope)
def ports(value):
    if not isinstance(value,list) or not 1<=len(value)<=16 or any(type(p) is not int or not 1<=p<=65535 for p in value):raise ValueError('Specify 1-16 TCP port numbers')
    if len(set(value))!=len(value):raise ValueError('Duplicate ports')
    return sorted(value)
def spec(value):
    if not isinstance(value,dict) or set(value)!={'kind','ports','duration_seconds'}:raise ValueError('Unknown experiment arguments')
    if value['kind'] not in KINDS:raise ValueError('Experiment is not allowlisted')
    value={'kind':value['kind'],'ports':ports(value['ports']),'duration_seconds':value['duration_seconds']}
    if type(value['duration_seconds']) is not int or not 1<=value['duration_seconds']<=60:raise ValueError('Deadline must be 1-60 seconds')
    if value['kind']=='host_discovery' and len(value['ports'])>4:raise ValueError('Discovery permits at most four approved connect probes')
    return value
def validate_target(target,now,require_approved=True):
    if not re.fullmatch('[a-z][a-z0-9_-]{2,39}',target.get('id','')):raise ValueError('Invalid target identifier')
    address(target['ip'],target['network']);ports(target['allowed_ports'])
    if not target['allowed_kinds'] or set(target['allowed_kinds'])-set(KINDS):raise ValueError('Target experiment scope is invalid')
    if not isinstance(target.get('declaration'),str) or not 20<=len(target['declaration'])<=1000:raise ValueError('Ownership/authorization declaration required')
    expiry=target['expires_at']
    if not isinstance(expiry,(int,float)) or not math.isfinite(expiry) or expiry<=now:raise ValueError('Target authorization expired')
    if require_approved and target.get('status')!='approved':raise ValueError('Target needs operator approval')
    return target
def validate_scope(target,experiment,now):
    validate_target(target,now);experiment=spec(experiment)
    if experiment['kind'] not in target['allowed_kinds'] or not set(experiment['ports']).issubset(target['allowed_ports']):raise ValueError('Experiment exceeds authorized target scope')
    return experiment
def nmap_argv(target,experiment):
    ip,_=address(target['ip'],target['network']);experiment=spec(experiment)
    selected=','.join(map(str,experiment['ports']))
    args=['/usr/bin/nmap','--unprivileged','-n','--disable-arp-ping','--max-retries','1','--max-parallelism','1',
          '--scan-delay','200ms','--host-timeout',str(experiment['duration_seconds'])+'s','-oX','-']
    if experiment['kind']=='host_discovery':args+=['-sn','-PS'+selected]
    else:args+=['-sT','-Pn','-p',selected]
    return args+[ip]

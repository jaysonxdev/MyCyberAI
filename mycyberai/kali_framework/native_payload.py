"""Fixed qualification jobs. Not a shell or a Kali tool executor. No import-time work."""
import json
import os
import select
import socket
import sys
import time

JOBS=frozenset({'echo','wait','tree','crash','flood'})


def main():
    if len(sys.argv)!=4:raise SystemExit(2)
    job,unit,preview=sys.argv[1:]
    if job not in JOBS or len(preview)!=64 or any(c not in '0123456789abcdef' for c in preview):raise SystemExit(2)
    expected='mycyberai-synthetic-'
    if not unit.startswith(expected) or not unit.endswith('.service'):raise SystemExit(2)
    # This gate runs after systemd applied sandboxing, before any qualification payload.
    with open('/proc/self/cgroup',encoding='ascii') as f:cgroup=f.read().strip()
    if not cgroup.startswith('0::/') or not cgroup.endswith('/'+unit):raise SystemExit(3)
    denied=[]
    for family in (socket.AF_INET,socket.AF_INET6,socket.AF_UNIX):
        try:probe=socket.socket(family,socket.SOCK_STREAM)
        except (PermissionError,OSError) as exc:
            if exc.errno not in (1,13,97):raise
            denied.append(True)
        else:probe.close();denied.append(False)
    if not all(denied):raise SystemExit(4)
    with open('/proc/self/status',encoding='ascii') as f:status=dict(line.split(':',1) for line in f if ':'in line)
    if status.get('NoNewPrivs','').strip()!='1' or int(status.get('CapEff','1').strip(),16)!=0:raise SystemExit(5)
    print(json.dumps({'ready':True,'pid':os.getpid(),'uid':os.getuid(),'unit':unit,'network_denied':True}),flush=True)
    readable,_,_=select.select([sys.stdin],[],[],3.0)
    if not readable or sys.stdin.buffer.readline(80)!=('GO '+preview+'\n').encode('ascii'):raise SystemExit(6)
    if job=='echo':print('SYNTHETIC native Python job completed; no Kali tool ran.',flush=True)
    elif job=='wait':time.sleep(30)
    elif job=='tree':
        child=os.fork()
        if child==0:time.sleep(30);os._exit(0)
        print('SYNTHETIC descendant created',flush=True);time.sleep(30)
    elif job=='crash':raise SystemExit(7)
    elif job=='flood':
        for _ in range(10000):print('SYNTHETIC bounded-output qualification '*20,flush=True)


if __name__=='__main__':main()

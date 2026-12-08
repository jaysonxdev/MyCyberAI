"""Fixed readonly payload; sandbox self-check precedes GO and exec. Inert on import."""
import hashlib
import json
import os
import select
import socket
import stat
import sys
from contextlib import ExitStack

FIXTURES='/opt/mycyberai-readonly/mycyberai/kali_framework/fixtures/'
PROFILES={'attended.readonly.uname.v1':('/usr/bin/uname','-a'),
          'attended.readonly.nmap_version.v1':('/usr/bin/nmap','--version'),
          'attended.readonly.strings.v1':('/usr/bin/x86_64-linux-gnu-strings','-a',FIXTURES+'harmless.txt'),
          'attended.readonly.file.v1':('/usr/bin/file','-b',FIXTURES+'harmless.txt'),
          'attended.readonly.sha256sum.v1':('/usr/bin/sha256sum',FIXTURES+'harmless.txt'),
          'attended.readonly.binwalk.v1':('/usr/bin/binwalk','-B',FIXTURES+'harmless.bin'),
          'attended.readonly.yara.v1':('/usr/bin/yara',FIXTURES+'harmless.yar',FIXTURES+'harmless.txt'),
          'attended.readonly.exiftool.v1':('/usr/bin/exiftool',FIXTURES+'harmless.jpg')}

DISABLED_PROFILES={
    'attended.readonly.binwalk.v1':'Binwalk profile disabled: the reviewed Kali entry point is a Python script.',
    'attended.readonly.yara.v1':'YARA profile disabled: YARA is absent from the reviewed Kali install.',
}

INTERPRETERS={'/usr/bin/perl'}
SCRIPT_PATHS={argv[0] for argv in PROFILES.values()}-{'/usr/bin/uname','/usr/bin/nmap'}

def open_pinned(stack,path,pin):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    stack.callback(os.close,fd)
    info=os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022 or info.st_size>67108864:raise SystemExit(7)
    h=hashlib.sha256()
    while chunk:=os.read(fd,65536):h.update(chunk)
    if h.hexdigest()!=pin:raise SystemExit(7)
    os.lseek(fd,0,os.SEEK_SET)
    return fd

def script_argv(argv,interpreter):
    if argv[0] not in SCRIPT_PATHS or interpreter not in INTERPRETERS:raise ValueError('Unreviewed script or interpreter')
    return [interpreter,*argv]

def pinned_command(stack,argv,pin,script_pin):
    fd=open_pinned(stack,argv[0],pin)
    header=os.read(fd,256)
    if script_pin is not None:
        if not header.startswith(b'\x7fELF'):raise SystemExit(7)
        script=open_pinned(stack,argv[1],script_pin)
        line, newline, _=os.read(script,256).partition(b'\n')
        # Perl can process switches from the shebang even when launched explicitly.
        shebang=line[2:].split()
        if not newline or not line.startswith(b'#!') or shebang not in ([argv[0].encode()],[argv[0].encode(),b'-w']):
            raise SystemExit(7)
        os.lseek(script,0,os.SEEK_SET)
        os.set_inheritable(script,True)
        argv=[argv[0],f'/proc/self/fd/{script}',*argv[2:]]
    elif header.startswith(b'#!'):
        raise SystemExit(7)
    return fd,argv

def main():
    if len(sys.argv) not in (5,7):raise SystemExit(2)
    profile,pin,unit,preview,*script=sys.argv[1:]
    if profile in DISABLED_PROFILES:
        print(DISABLED_PROFILES[profile],file=sys.stderr)
        raise SystemExit(2)
    if profile not in PROFILES or any(len(v)!=64 or any(c not in '0123456789abcdef' for c in v) for v in (pin,preview,*script[1:])):
        raise SystemExit(2)
    argv=list(PROFILES[profile])
    if script:
        try:argv=script_argv(argv,script[0])
        except ValueError:raise SystemExit(2)
    if os.getuid()==0 or os.getuid()!=os.geteuid():raise SystemExit(3)
    with open('/proc/self/cgroup',encoding='ascii')as stream:group=stream.read(4097).strip()
    if group!='0::/system.slice/'+unit:raise SystemExit(3)
    for family in (socket.AF_INET,socket.AF_INET6,socket.AF_UNIX):
        try:probe=socket.socket(family,socket.SOCK_STREAM)
        except OSError as exc:
            if exc.errno not in (1,13,97):raise
        else:probe.close();raise SystemExit(4)
    with open('/proc/self/status',encoding='ascii')as stream:status=dict(line.split(':',1)for line in stream if ':'in line)
    if status.get('NoNewPrivs','').strip()!='1' or int(status.get('CapEff','1').strip(),16)!=0:raise SystemExit(5)
    # Keep the verified descriptors through exec.
    with ExitStack() as stack:
        fd,argv=pinned_command(stack,argv,pin,script[1] if script else None)
        print(json.dumps({'ready':True,'pid':os.getpid(),'uid':os.getuid(),'unit':unit,'network_denied':True}),flush=True)
        if not select.select([sys.stdin],[],[],3)[0] or sys.stdin.buffer.readline(80)!=('GO '+preview+'\n').encode():raise SystemExit(6)
        os.execve(fd,argv,{'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})

if __name__=='__main__':main()

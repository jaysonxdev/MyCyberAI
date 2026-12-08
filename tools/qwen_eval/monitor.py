"""Read-only C1 snapshot preparation. Never starts/stops services or sends requests."""
import argparse
import csv
import hashlib
import io
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from .paths import external_path


def file_sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def endpoint(value):
    import ipaddress
    host,port=value.rsplit(":",1)
    host=host.strip("[]")
    try:address=ipaddress.ip_address(host)
    except ValueError:return {"kind":"UNKNOWN","host":host,"port":port}
    address=getattr(address,"ipv4_mapped",None) or address
    return {"kind":"LOOPBACK" if address.is_loopback else "WILDCARD" if address.is_unspecified else "EXTERNAL",
            "host":str(address),"port":port}


def process_identity(pid):
    import ctypes as C
    from ctypes import wintypes as W
    from deployment.teacher_candidate.windows_integrity import WindowsIntegrity
    guard=WindowsIntegrity()
    with guard.process(pid) as handle:
        identity=guard.identity(handle)
        created=W.FILETIME();exited=W.FILETIME();kernel=W.FILETIME();user=W.FILETIME()
        times=guard.k.GetProcessTimes;times.argtypes=[W.HANDLE,C.POINTER(W.FILETIME),C.POINTER(W.FILETIME),C.POINTER(W.FILETIME),C.POINTER(W.FILETIME)];times.restype=W.BOOL
        if not times(handle,C.byref(created),C.byref(exited),C.byref(kernel),C.byref(user)):
            raise PermissionError("Process creation time unavailable")
        return {"image":identity['image'],"sid":identity['sid'],
                "created_filetime":(created.dwHighDateTime<<32)|created.dwLowDateTime}


def snapshot(pid, files=(), *, run=subprocess.run, platform=os.name, identity_reader=None, expected_processes=None, require_ollama=False):
    if type(pid) is not int or pid<=0:raise ValueError("Recorded harness PID required")
    if platform!="nt":raise RuntimeError("Windows monitoring kit unavailable")
    ports=run(["netstat","-ano"],capture_output=True,text=True,check=True,timeout=15).stdout
    processes=run(["tasklist","/FO","CSV","/NH"],capture_output=True,text=True,check=True,timeout=15).stdout
    selected=[];violations=[];observed={};server=False
    # Discover every PID participating in the desktop UI port, not only familiar image names.
    ui_pids=set()
    for line in ports.splitlines():
        columns=line.split()
        if columns and columns[-1].isdigit() and any(value.rsplit(':',1)[-1]=='58093' for value in columns[1:3]):
            ui_pids.add(int(columns[-1]))
    for row in csv.reader(io.StringIO(processes)):
        if len(row)<2 or not row[1].isdigit():continue
        number=int(row[1]);name=row[0].casefold()
        if number==pid:role="harness"
        elif name=="ollama app.exe":role="ollama_desktop"
        elif name in {"ollama.exe","ollama_llama_server.exe"}:role="ollama_server";server=True
        elif name.startswith("ollama"):role="ollama_related_unknown"
        elif number in ui_pids:role="ollama_ui_port_unattributed"
        else:continue
        selected.append(row);identity=None
        if identity_reader:
            try:identity=identity_reader(number)
            except Exception:violations.append("Process identity unavailable: "+str(number))
        if role in {"ollama_related_unknown","ollama_ui_port_unattributed"}:violations.append("Unrecognized Ollama/UI-related process: "+str(number))
        if number in observed:violations.append("Duplicate process identity row: "+str(number))
        observed[number]={"pid":number,"image_name":row[0],"role":role,"identity":identity,"connections":[]}
    for number in ui_pids-set(observed):
        observed[number]={"pid":number,"image_name":None,"role":"ollama_ui_port_unattributed","identity":None,"connections":[]}
        violations.append("UI-port owner missing from process inventory: "+str(number))
    if pid not in observed:
        violations.append("Recorded harness PID was not found; do not assume the session is active")
        observed[pid]={"pid":pid,"image_name":None,"role":"harness","identity":None,"connections":[]}
    if require_ollama and not server:violations.append("No Ollama server process observed; do not start one automatically")
    if expected_processes is not None:
        if set(expected_processes)!={str(n) for n in observed}:violations.append("Observed PID set differs from accepted process baseline")
        for number,record in observed.items():
            if record['identity'] is None or expected_processes.get(str(number))!=record['identity']:
                violations.append("Process identity/creation-time mismatch: "+str(number))
    owned=[]
    for line in ports.splitlines():
        columns=line.split()
        if not columns or not columns[-1].isdigit() or int(columns[-1]) not in observed:continue
        number=int(columns[-1]);owned.append(line.strip());role=observed[number]['role']
        try:
            if columns[0]=='TCP' and len(columns)==5:
                local,remote=endpoint(columns[1]),endpoint(columns[2]);state=columns[3]
                classification='LOCALHOST_ONLY'
                if state=='LISTENING':
                    if local['kind']!='LOOPBACK':classification='EXPOSED_LISTENER'
                elif local['kind']!='LOOPBACK' or remote['kind']!='LOOPBACK':classification='EXTERNAL_OR_UNKNOWN_CONNECTION'
                if role=='harness' and (remote['host']!='127.0.0.1' or remote['port']!='11434' or state=='LISTENING'):
                    classification='UNAPPROVED_HARNESS_ENDPOINT'
                entry={'protocol':'TCP','local':local,'remote':remote,'state':state,'classification':classification,
                       'local_ui_port_58093':local['port']=='58093' or remote['port']=='58093'}
            elif columns[0]=='UDP' and len(columns)==4:
                entry={'protocol':'UDP','local':endpoint(columns[1]),'remote':columns[2],'classification':'UDP_REMOTE_NOT_OBSERVABLE'}
                classification=entry['classification']
            else:raise ValueError('Malformed network row')
        except (ValueError,IndexError):
            entry={'classification':'MALFORMED_NETWORK_ROW'};classification=entry['classification']
        observed[number]['connections'].append(entry)
        if classification!='LOCALHOST_ONLY':violations.append(str(number)+': '+classification)
    return {"timestamp_utc":datetime.now(timezone.utc).isoformat(),"pid":pid,"process_rows":selected,"tcp_rows":owned,
            "observed_processes":list(observed.values()),"stop_observations":violations,
            "sha256":{str(Path(p)):file_sha256(p) for p in files},
            "ui_port_58093":{"pids":sorted(ui_pids),"status":"OBSERVED" if ui_pids else "NOT_OBSERVED_IN_THIS_SNAPSHOT"},
            "network_isolation_verified":False,
            "claim":"READ_ONLY_POINT_IN_TIME_SNAPSHOT_NOT_NETWORK_ISOLATION_PROOF"}


def main():
    from .c1_issuance import load
    from .c1_workspace import check_private, write_new
    from .c1_preflight import read_json, canonical
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pid",type=int,required=True)
    p.add_argument("--workspace",type=Path,required=True)
    p.add_argument("--readiness-sha256",required=True)
    p.add_argument("--expected-processes",type=Path,required=True)
    p.add_argument("--hash-file",type=Path,action="append",default=[])
    p.add_argument("--output-name",required=True)
    args=p.parse_args()
    import re
    if not re.fullmatch(r"snapshot-[A-Za-z0-9-]{8,80}\.json",args.output_name):raise ValueError("Fresh snapshot filename required")
    root,_,_,_=load(args.workspace,args.readiness_sha256)
    for path in args.hash_file:
        if path.resolve().is_relative_to(root):raise ValueError("Never hash authority credentials into a snapshot")
    output=check_private(root/'snapshots')/args.output_name
    if output.exists():raise FileExistsError("Preserve prior snapshots")
    expected=read_json(args.expected_processes)
    result=snapshot(args.pid,args.hash_file,identity_reader=process_identity,expected_processes=expected,require_ollama=True)
    write_new(output,canonical(result))
    return 1 if result['stop_observations'] else 0


if __name__=="__main__":raise SystemExit(main())

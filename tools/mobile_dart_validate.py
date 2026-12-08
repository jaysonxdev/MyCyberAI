"""Manual cached-only Dart analysis/tests. No pub, dartdev, sockets or downloads."""
import argparse,json,os,queue,subprocess,tempfile,threading,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SDK=Path(r"C:\src\flutter\bin\cache\dart-sdk\bin")
SOURCE="9c50662494e3850531dbb5baaddf1816fb24838f"

def main():
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args();out=a.output.resolve()
    if out.exists() or not out.is_relative_to(ROOT/'docs/final-integration'):raise ValueError('Fresh evidence path required')
    data={'actual_inference':False,'actual_devices':False,'dependency_fetch':False,'source':SOURCE}
    code=2
    try:
        for f in [SDK/'dart.exe',SDK/'dartaotruntime.exe',SDK/'snapshots/analysis_server_aot.dart.snapshot']:
            if not f.is_file():raise FileNotFoundError(str(f))
        env=dict(os.environ,CI='true',FLUTTER_SUPPRESS_ANALYTICS='true',DART_SUPPRESS_ANALYTICS='true')
        with tempfile.TemporaryDirectory(prefix='mobile-dart-offline-') as folder:
            temp=Path(folder)
            mapping=json.loads(subprocess.check_output(['git','-c','safe.directory=*','show',SOURCE+':mobile_companion/.dart_tool/package_config.json'],cwd=ROOT))
            additions=json.loads((ROOT/'mobile_companion/offline_packages.json').read_text())
            cache=Path(os.environ.get('LOCALAPPDATA',str(Path.home()/'AppData/Local')))/'Pub/Cache/hosted/pub.dev'
            existing={p['name'] for p in mapping['packages']}
            for name,version in additions.items():
                if name not in existing:
                    package=cache/(name+'-'+version)
                    spec=(package/'pubspec.yaml').read_text()
                    import re
                    minimum=re.search(r'sdk:\s*["\']?[\^>= ]*(\d+\.\d+)',spec)
                    if not minimum:raise ValueError('Missing SDK metadata '+name)
                    mapping['packages'].append(dict(name=name,rootUri=package.as_uri()+'/',packageUri='lib/',languageVersion=minimum.group(1)))
            for entry in mapping['packages']:
                if entry['name']=='mycyberai_mobile_companion':entry['rootUri']=(ROOT/'mobile_companion').as_uri()+'/'
                uri=entry['rootUri']
                if not uri.startswith('file:///'):raise ValueError('Only cached local package roots allowed')
                from urllib.parse import unquote
                local=Path(unquote(uri.removeprefix('file:///')))
                if not local.is_dir():raise FileNotFoundError('Missing offline package '+entry['name'])
            config=temp/'package_config.json';config.write_text(json.dumps(mapping),encoding='utf-8')
            env['MYCYBERAI_MOBILE_TEST_ROOT']=str(temp/'test-data');(temp/'test-data').mkdir()
            env['MYCYBERAI_MOBILE_DATA_DIR']=str(temp/'independent-data')
            version=subprocess.run([str(SDK/'dart.exe'),'--version'],capture_output=True,text=True,env=env,timeout=10)
            data['version']=dict(returncode=version.returncode,output=version.stdout+version.stderr)
            command=[str(SDK/'dart.exe'),'--disable-dart-dev','--packages='+str(config),'test/offline_runner.dart']
            tests=subprocess.run(command,cwd=ROOT/'mobile_companion',capture_output=True,text=True,encoding='utf-8',env=env,timeout=60)
            data['tests']=dict(command=command,returncode=tests.returncode,stdout=tests.stdout,stderr=tests.stderr)
            probes=[]
            for probe,expected in [('persistence_preflight.dart',0),('persistence_restart_probe.dart',0),('persistence_crash_probe.dart',77),('persistence_restart_probe.dart',0)]:
                cmd=[str(SDK/'dart.exe'),'--disable-dart-dev','--packages='+str(config),'test/'+probe]
                result=subprocess.run(cmd,cwd=ROOT/'mobile_companion',capture_output=True,text=True,encoding='utf-8',env=env,timeout=30)
                probes.append(dict(command=cmd,expected_exit=expected,returncode=result.returncode,stdout=result.stdout,stderr=result.stderr))
                if result.returncode!=expected:break
            data['persistence_probes']=probes

            command=[str(SDK/'dartaotruntime.exe'),str(SDK/'snapshots/analysis_server_aot.dart.snapshot'),'--protocol=analyzer','--cache='+str(temp/'analysis-cache'),'--packages='+str(config)]
            proc=subprocess.Popen(command,cwd=ROOT/'mobile_companion',stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8',env=env)
            q=queue.Queue();events=[];diagnostics={};complete=False
            def read():
                for line in proc.stdout:q.put(line)
            threading.Thread(target=read,daemon=True).start()
            def send(id,method,params):
                proc.stdin.write(json.dumps(dict(id=id,method=method,params=params))+'\n');proc.stdin.flush()
            try:
                send('1','server.setSubscriptions',{'subscriptions':['STATUS']})
                send('2','analysis.setAnalysisRoots',{'included':[str(ROOT/'mobile_companion/lib'),str(ROOT/'mobile_companion/test')],'excluded':[]})
                end=time.monotonic()+55;ack=False;busy_seen=False
                while time.monotonic()<end:
                    try:event=json.loads(q.get(timeout=1))
                    except queue.Empty:continue
                    events.append(event)
                    if event.get('id')=='2':ack=True
                    if event.get('event')=='analysis.errors':diagnostics[event['params']['file']]=event['params']['errors']
                    if event.get('event')=='server.status':
                        busy=event.get('params',{}).get('analysis',{}).get('isAnalyzing')
                        if busy:busy_seen=True
                        if ack and busy_seen and busy is False:complete=True;break
                send('3','server.shutdown',{});_,stderr=proc.communicate(timeout=5)
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
            findings=[dict(file=f,**d) for f,ds in diagnostics.items() for d in ds]
            data['analyzer']=dict(command=command,returncode=proc.returncode,complete=complete,diagnostics=findings,events=events,stderr=stderr)
            errors=[f for f in findings if f.get('severity')=='ERROR']
            code=0 if tests.returncode==0 and version.returncode==0 and complete and not errors and proc.returncode==0 and len(probes)==4 and all(p['returncode']==p['expected_exit'] for p in probes) else 1
    except (OSError,ValueError,subprocess.SubprocessError) as error:
        data['unavailable_or_failed']=str(error)
    data['returncode']=code;out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(data,indent=2),encoding='utf-8')
    print(json.dumps({'returncode':code,'tests':data.get('tests',{}).get('stdout'),'analyzer_complete':data.get('analyzer',{}).get('complete'),'limitation':data.get('unavailable_or_failed')}));return code
if __name__=='__main__':raise SystemExit(main())

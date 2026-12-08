"""In-memory executor double. No processes, sockets, HTTP or guest access."""
import hashlib
import json

class FakeHTTPExecutor:
    evidence_kind='test_fixture'
    def __init__(self):self.running=False;self.artifacts={};self.operations=[];self.cleaned=False
    async def execute(self,session,ident,preview):
        r=preview['request'];key=(r['capability'],r['operation']);self.operations.append(key)
        code=0;artifact=None
        if key==('http_fixture','start'):
            self.running=True;text=json.dumps({'fixture':'ready','owned':True,'address':'127.0.0.1','port':18080})
        elif key==('http_fixture','stop'):
            self.running=False;text='Owned fixture stopped (FAKE EXECUTOR)'
        elif key in {('http_fixture','inspect'),('socket_observation','owned_process')}:
            text=json.dumps({'owned':True,'running':self.running,'process_handle':'fake-owned-fixture' if self.running else None})
        elif key==('socket_observation','listeners'):
            text='LISTEN 0 1 127.0.0.1:18080 0.0.0.0:* (FAKE EXECUTOR)' if self.running else ''
        elif key==('http_request','get'):
            code=0 if self.running else 7
            text='HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nSynthetic training body\n' if self.running else 'FAKE: fixture is not listening'
            if self.running:
                name='artifact_'+ident.replace('-','');raw=text.encode();self.artifacts[name]=raw
                artifact={'id':name,'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw),'media_type':'text/plain'}
        else:
            raw=self.artifacts[r['parameters']['artifact_id']];text=raw[:4096].decode();code=0
        seq=0
        terminal=('exited',{'exit_code':code}) if key[0]=='http_request' or key==('socket_observation','listeners') else ('completed',{'exit_code':None,'persistent_process':self.running})
        for typ,data in [('started',{'process_handle':'fake-request-'+ident,'preview_digest':preview['digest']}),
                         ('stdout',{'text':text,'truncated':False})]+([('resource_state',{'fixture':'ready' if self.running else 'stopped','owned':True})] if key[0] in {'http_fixture','socket_observation'} else [])+([('artifact',artifact)] if artifact else [])+[terminal]:
            yield {'version':1,'request_id':ident,'sequence':seq,'type':typ,'at':float(seq),
                   'evidence_kind':'test_fixture','data':data};seq+=1
    async def cleanup(self,session):self.running=False;self.cleaned=True;return True

"""Bounded untrusted diagnostic sink. Never stores arbitrary stderr text."""
import hashlib
import json
import threading

PHASES={'ENTRY','IMPORT','CONFIGURATION','NATIVE_IDENTITY','CONTEXT','HANDLES',
        'RESOURCES','WATCHDOG_READY','FAILURE','RETURN',
        'STARTUP_CLEANUP_COMPLETE','STARTUP_CLEANUP_FAILURE',
        'WORKER_HANDLE','CONTROL_HANDLE','PARENT_HANDLE','PARENT_IDENTITY',
        'PARENT_PID','PARENT_LIVENESS','SUPERVISOR_JOB','PARENT_JOB','WORKER_JOB_QUERY'}
ERROR_TYPES={'ImportError','ModuleNotFoundError','OSError','PermissionError','FileNotFoundError',
             'ValueError','TypeError','KeyError','RuntimeError','TimeoutError','MemoryError',
             'AssertionError','KeyboardInterrupt','SystemExit','UNKNOWN'}


def exception_metadata(error):
    name=type(error).__name__
    return {'error_type':name if name in ERROR_TYPES else 'UNKNOWN',
            'winerror':error.winerror if type(getattr(error,'winerror',None)) is int else None}


class StartupDiagnostics:
    def __init__(self,run_id,persist):
        self.run_id,self.persist=run_id,persist
        self.lock=threading.RLock();self.thread=None;self.stream=None
        self.hash=hashlib.sha256();self.pending=b''
        self.state={'run_id':run_id,'phases':[],'stderr_bytes':0,'stderr_sha256':self.hash.hexdigest(),
                    'stderr_text_retained':False,'malformed_records':0,'truncated':False,
                    'sink_failed':False,'reader_failed':False,'eof':False,'exit_code':None}
        self._save()

    def _save(self):
        try:self.persist(json.loads(json.dumps(self.state)))
        except BaseException:self.state['sink_failed']=True

    def feed(self,raw):
        with self.lock:
            self.hash.update(raw);self.state['stderr_bytes']+=len(raw)
            self.state['stderr_sha256']=self.hash.hexdigest()
            # Hash/drain excess stderr; retain only <=32 whitelisted records.
            if self.state['stderr_bytes']>16384:
                self.state['truncated']=True;self.pending=b'';self._save();return
            self.pending+=raw
            if len(self.pending)>4096 and b'\n' not in self.pending:
                self.state['truncated']=True;self.pending=b'';self._save();return
            while b'\n' in self.pending:
                line,self.pending=self.pending.split(b'\n',1)
                try:
                    value=json.loads(line)
                    if (len(line)>1024 or type(value) is not dict or
                        set(value)!={'run_id','phase','error_type','winerror'} or
                        value['run_id']!=self.run_id or value['phase'] not in PHASES or
                        not (value['error_type'] is None or type(value['error_type']) is str and value['error_type'] in ERROR_TYPES) or
                        not (value['winerror'] is None or type(value['winerror']) is int and 0<=value['winerror']<=0xffffffff)):
                        raise ValueError('Untrusted diagnostics')
                    if len(self.state['phases'])<32:self.state['phases'].append(value)
                    else:self.state['truncated']=True
                except BaseException:self.state['malformed_records']+=1
            self._save()

    def attach(self,stream):
        self.stream=stream
        def read():
            try:
                while True:
                    raw=stream.read1(1024) if hasattr(stream,'read1') else stream.read(1024)
                    if not raw:break
                    self.feed(raw)
                with self.lock:self.state['eof']=True
            except BaseException:
                with self.lock:self.state['reader_failed']=True
            finally:
                try:stream.close()
                except BaseException:self.state['reader_failed']=True
                with self.lock:self._save()
        self.thread=threading.Thread(target=read,name='q1-startup-diagnostics',daemon=True)
        try:self.thread.start()
        except BaseException:
            self.state['reader_failed']=True;self.thread=None
            try:stream.close()
            except BaseException:pass
            self._save();raise

    def finish(self,exit_code):
        if self.thread:self.thread.join(.5)
        with self.lock:
            self.state['exit_code']=exit_code if type(exit_code) is int else None
            self.state['reader_alive']=bool(self.thread and self.thread.is_alive())
            self._save()
            return json.loads(json.dumps(self.state))

    def snapshot(self):
        with self.lock:return json.loads(json.dumps(self.state))

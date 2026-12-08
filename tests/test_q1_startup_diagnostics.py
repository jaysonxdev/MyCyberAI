"""Public synthetic bytes/processes and native doubles only; no installed Q1."""
import io
import json
import unittest
from unittest.mock import patch
from mycyberai.tutor.q1_diagnostics import StartupDiagnostics
from mycyberai.tutor.q1_supervisor_startup import run
from mycyberai.tutor.q1_watchdog import watchdog

RUN='1d62969d-1b07-4fc3-a2db-45d9b9925104'


class Tests(unittest.TestCase):
    def test_import_configuration_resource_errors_are_recorded_without_secret(self):
        for case in ('import','configuration','resources'):
            saved=[];sink=StartupDiagnostics(RUN,saved.append)
            def emit(value):sink.feed((json.dumps(value)+'\n').encode())
            def load():
                if case=='import':raise ImportError('DO_NOT_LOG_SECRET')
                def worker(*handles,diagnostic):
                    diagnostic('RESOURCES')
                    raise OSError('DO_NOT_LOG_SECRET')
                return worker
            code=run(RUN,[-1,2,3] if case=='configuration' else [1,2,3],load,emit)
            result=sink.finish(code)
            self.assertEqual(code,2);self.assertEqual(result['phases'][-1]['phase'],'FAILURE')
            self.assertNotIn('DO_NOT_LOG_SECRET',json.dumps(saved))

    def test_early_resource_cleanup_survives_diagnostic_and_close_failures(self):
        calls=[]
        def early(a,b,c,phase,startup,handed_off):
            startup.append(lambda:calls.append('first'))
            def bad_close():calls.append('second');raise OSError('close double')
            startup.append(bad_close)
            phase('RESOURCES');raise OSError('resource double')
        with patch('mycyberai.tutor.q1_watchdog._watchdog',side_effect=early):
            with self.assertRaises(OSError):
                watchdog(1,2,3,diagnostic=lambda _:(_ for _ in ()).throw(OSError()))
        self.assertEqual(calls,['second','first'])

    def test_sink_failure_cannot_replace_startup_failure_or_skip_cleanup(self):
        sink=StartupDiagnostics(RUN,lambda _:(_ for _ in ()).throw(OSError('disk double')))
        closed=[]
        def worker(*handles,diagnostic):
            try:diagnostic('RESOURCES');raise RuntimeError('private')
            finally:closed.append(True)
        code=run(RUN,[1,2,3],lambda:worker,lambda value:sink.feed((json.dumps(value)+'\n').encode()))
        self.assertEqual(code,2);self.assertEqual(closed,[True]);self.assertTrue(sink.finish(code)['sink_failed'])

    def test_untrusted_stderr_is_hashed_not_logged_and_memory_bounded(self):
        saved=[];sink=StartupDiagnostics(RUN,saved.append)
        sink.feed(b'PRIVATE_RAW_TRACEBACK\n')
        sink.feed(b'x'*20000)
        result=sink.finish(-1)
        self.assertTrue(result['truncated']);self.assertEqual(result['exit_code'],-1)
        self.assertNotIn('PRIVATE_RAW_TRACEBACK',json.dumps(saved))
        self.assertLess(len(json.dumps(result)),4096)

    def test_reader_eof_close_and_exit_capture(self):
        saved=[];sink=StartupDiagnostics(RUN,saved.append)
        stream=io.BytesIO(b'unknown stderr\n');sink.attach(stream)
        result=sink.finish(2)
        self.assertTrue(result['eof']);self.assertFalse(result['reader_alive'])
        self.assertTrue(stream.closed);self.assertEqual(result['exit_code'],2)

    def test_reader_thread_creation_failure_closes_pipe(self):
        sink=StartupDiagnostics(RUN,lambda _:None);stream=io.BytesIO(b'public')
        with patch('threading.Thread.start',side_effect=RuntimeError('thread double')):
            with self.assertRaises(RuntimeError):sink.attach(stream)
        self.assertTrue(stream.closed);self.assertTrue(sink.finish(None)['reader_failed'])

    def test_wrong_run_and_unknown_fields_do_not_gain_authority(self):
        sink=StartupDiagnostics(RUN,lambda _:None)
        sink.feed(json.dumps({'run_id':'wrong','phase':'WATCHDOG_READY','error_type':None,'winerror':None}).encode()+b'\n')
        self.assertEqual(sink.finish(None)['phases'],[])

    def test_arbitrary_error_class_name_cannot_leak_into_diagnostics(self):
        records=[]
        secret_type=type('PRIVATE_CUSTOM_CLASS',(Exception,),{})
        run(RUN,[1,2,3],lambda:(_ for _ in ()).throw(secret_type()),records.append)
        self.assertEqual(records[-1]['error_type'],'UNKNOWN')
        self.assertNotIn('PRIVATE_CUSTOM_CLASS',json.dumps(records))

    def test_success_is_only_diagnostics_not_readiness_authority(self):
        records=[]
        code=run(RUN,[1,2,3],lambda:lambda *args,diagnostic:diagnostic('WATCHDOG_READY'),records.append)
        self.assertEqual(code,0);self.assertEqual(records[-1]['phase'],'RETURN')

    def test_real_child_import_error_is_captured_without_native_calls(self):
        import subprocess,sys
        # Only a public synthetic import failure; not q1_supervisor_startup CLI.
        code=('from mycyberai.tutor.q1_supervisor_startup import run;import json,sys;'
              'sys.exit(run("'+RUN+'",[1,2,3],'
              'lambda:__import__("public_missing_q1_test_module"),'
              'lambda v:print(json.dumps(v),file=sys.stderr,flush=True)))')
        child=subprocess.Popen([sys.executable,'-c',code],stderr=subprocess.PIPE,stdout=subprocess.DEVNULL)
        sink=StartupDiagnostics(RUN,lambda _:None);sink.attach(child.stderr)
        try:exit_code=child.wait(timeout=5)
        finally:
            if child.poll() is None:child.kill();child.wait(timeout=5)
        result=sink.finish(exit_code)
        self.assertEqual(result['exit_code'],2)
        self.assertEqual(result['phases'][-1]['error_type'],'ModuleNotFoundError')

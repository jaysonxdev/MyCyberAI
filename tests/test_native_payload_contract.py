"""Run only helper gates with fake proc/socket/stdio; never run a native process."""
import contextlib
import io
from types import SimpleNamespace
import unittest
from unittest.mock import patch,MagicMock
from mycyberai.kali_framework import native_payload
from mycyberai.kali_framework.native_systemd import unit_name
from test_native_synthetic_worker import IDENT

class PayloadTests(unittest.TestCase):
    def run_payload(self,*,job='echo',go=True,network_denied=True,cgroup=True,privileges=True):
        out=io.StringIO();unit=unit_name(IDENT);pin='c'*64
        def proc(path,*args,**kwargs):
            if str(path)=='/proc/self/cgroup':return io.StringIO('0::/qualified/'+unit if cgroup else '0::/outside')
            if str(path)=='/proc/self/status':return io.StringIO('NoNewPrivs: '+('1' if privileges else '0')+'\nCapEff: 0000000000000000\n')
            raise AssertionError('Unexpected read')
        stdin=SimpleNamespace(buffer=io.BytesIO(('GO '+pin+'\n').encode() if go else b'wrong\n'))
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch('sys.argv',['helper',job,unit,pin]));stack.enter_context(patch('builtins.open',side_effect=proc))
            stack.enter_context(patch('sys.stdin',stdin));stack.enter_context(patch('sys.stdout',out))
            stack.enter_context(patch('select.select',return_value=([stdin],[],[])))
            stack.enter_context(patch('os.getuid',return_value=1000,create=True));stack.enter_context(patch('os.getpid',return_value=1234))
            stack.enter_context(patch('socket.AF_UNIX',1,create=True)) # Synthetic Linux constant on Windows.
            socket=stack.enter_context(patch('socket.socket'))
            if network_denied:socket.side_effect=PermissionError(1,'Synthetic seccomp refusal')
            native_payload.main()
        return out.getvalue()
    def test_fixed_echo_only_after_both_gates(self):
        out=self.run_payload();self.assertIn('"ready": true',out);self.assertIn('no Kali tool ran',out)
    def test_wrong_gate_message_refused(self):
        with self.assertRaises(SystemExit) as error:self.run_payload(go=False)
        self.assertEqual(error.exception.code,6)
    def test_network_capability_causes_refusal_not_a_probe_connection(self):
        with self.assertRaises(SystemExit) as error:self.run_payload(network_denied=False)
        self.assertEqual(error.exception.code,4)
    def test_wrong_cgroup_and_privilege_posture_refused(self):
        for options,code in [({'cgroup':False},3),({'privileges':False},5)]:
            with self.subTest(options=options):
                with self.assertRaises(SystemExit) as error:self.run_payload(**options)
                self.assertEqual(error.exception.code,code)
    def test_shell_and_unknown_job_refused_before_proc_or_socket(self):
        with self.assertRaises(SystemExit) as error:self.run_payload(job='sh -c id')
        self.assertEqual(error.exception.code,2)

"""Real startup guard path with native API doubles; no Windows activation."""
from contextlib import ExitStack
from pathlib import PureWindowsPath
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch
from mycyberai.tutor import q1_watchdog as w
from mycyberai.tutor.q1_diagnostics import PHASES


class Tests(unittest.TestCase):
    def test_each_handle_parent_and_job_rejection_has_exact_phase(self):
        cases=('WORKER_HANDLE','CONTROL_HANDLE','PARENT_HANDLE','PARENT_IDENTITY',
               'PARENT_PID','PARENT_LIVENESS','SUPERVISOR_JOB','PARENT_JOB','WORKER_JOB_QUERY')
        for bad in cases:
            with self.subTest(bad=bad),ExitStack() as stack:
                parent={'pid':41};events=[]
                native=SimpleNamespace(operator=Mock(),close=Mock(return_value=True),
                    sec=SimpleNamespace(identity=lambda:{'image':str(PureWindowsPath(w.CODE_ROOT)/'supervisor/python.exe')},current=lambda:99),
                    observe=Mock(return_value=parent),alive=Mock(return_value=True),member=Mock(return_value=True))
                c={'run_id':'59d2ffa0-1b72-4c0e-8112-1c4d74d26bd2','operator_sid':w.OPERATOR_SID,
                   'account_sid':w.ACCOUNT_SID,'purpose':'HOST_ONLY_DISPOSABLE_Q1','expires_tick':60000,
                   'issued_tick':0,'operator':parent,'worker_job':'public-double'}
                index={'WORKER_HANDLE':1,'CONTROL_HANDLE':2,'PARENT_HANDLE':3}
                def inherited(n,value):
                    if value==index.get(bad):raise PermissionError('public handle double')
                    return value
                if bad=='PARENT_IDENTITY':native.observe.return_value={'pid':42}
                if bad=='PARENT_LIVENESS':native.alive.return_value=False
                if bad=='SUPERVISOR_JOB':native.member.side_effect=[False]
                if bad=='PARENT_JOB':native.member.side_effect=[True,False]
                for target,value in [('Native',lambda:native),('read_public',lambda *a:c),
                    ('validate_manifest',lambda m:m),('inherited',inherited)]:
                    stack.enter_context(patch.object(w,target,value))
                stack.enter_context(patch.object(w.os,'getppid',return_value=42 if bad=='PARENT_PID' else 41))
                stack.enter_context(patch.object(w.Job,'active',side_effect=PermissionError('public query double') if bad=='WORKER_JOB_QUERY' else None,return_value=0))
                with self.assertRaises(PermissionError):w.watchdog(1,2,3,diagnostic=lambda phase,error=None:events.append(phase))
                self.assertEqual(events[-2],bad)
                self.assertEqual(events[-1],'STARTUP_CLEANUP_COMPLETE')
                self.assertIn(bad,PHASES)
                expected=0 if bad=='WORKER_HANDLE' else 1 if bad=='CONTROL_HANDLE' else 2 if bad=='PARENT_HANDLE' else 3
                self.assertEqual(native.close.call_count,expected)

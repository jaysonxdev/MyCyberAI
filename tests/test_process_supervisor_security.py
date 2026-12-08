"""Mock-only ownership/cleanup regressions; no child, signal, Kali or credentials."""
import ast
from contextlib import ExitStack, contextmanager
import inspect
import math
from pathlib import Path
import signal
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch
from lab_runner import process as p
from lab_runner import agent
from lab_runner.protocol import digest, nmap_argv

class SupervisorSecurity(unittest.TestCase):
    def child(self):
        child=Mock(pid=424242,returncode=None)
        def reap(*args,**kwargs):
            child.returncode=0
            return 0
        child.wait.side_effect=reap
        return child

    @contextmanager
    def fixture(self,child):
        with ExitStack() as s:
            s.enter_context(patch.object(p.os,'name','posix'))
            observe=s.enter_context(patch.object(p,'observe_child',return_value=None))
            kill=s.enter_context(patch.object(p.os,'killpg',create=True))
            s.enter_context(patch.object(p.signal,'SIGKILL',9,create=True))
            exists=s.enter_context(patch.object(p,'group_exists',return_value=False))
            s.enter_context(patch.object(p.time,'sleep'))
            yield observe,kill,exists

    def test_original_already_reaped_defect_is_rejected_without_signals(self):
        child=self.child();child.returncode=0
        with patch.object(p.os,'name','posix'),patch.object(p.signal,'SIGKILL',9,create=True),patch.object(p.time,'sleep'),patch.object(p.os,'killpg',create=True) as kill:
            with self.assertRaises(p.CleanupUnconfirmed):p.kill_tree(child)
        kill.assert_not_called();child.wait.assert_not_called()

    def test_normal_signals_finish_before_only_reap(self):
        child=self.child();order=[]
        def send(*args):order.append(('signal',args,child.returncode))
        def reap(*args,**kwargs):
            order.append(('wait',args,kwargs));child.returncode=0;return 0
        child.wait.side_effect=reap
        with self.fixture(child) as (_,kill,_):
            kill.side_effect=send;p.kill_tree(child)
        self.assertEqual([v[0] for v in order],['signal','signal','wait'])
        self.assertTrue(all(v[2] is None for v in order[:2]))
        self.assertEqual([v[1][1] for v in order[:2]],[signal.SIGTERM,9])
        self.assertEqual(order[2][1],());self.assertEqual(set(order[2][2]),{'timeout'})
        duration=order[2][2]['timeout']
        self.assertIs(type(duration),float);self.assertTrue(math.isfinite(duration));self.assertGreater(duration,0);self.assertLessEqual(duration,.4)
        child.poll.assert_not_called();child.communicate.assert_not_called()

    def test_leader_exit_does_not_skip_descendant_kill(self):
        child=self.child()
        with self.fixture(child) as (observe,kill,_):
            observe.return_value=SimpleNamespace(si_pid=child.pid)
            p.kill_tree(child)
        self.assertEqual(kill.call_count,2);child.wait.assert_called_once_with(timeout=.4)

    def test_missing_group_does_not_skip_escalation_or_reap(self):
        child=self.child()
        with self.fixture(child) as (_,kill,_):
            kill.side_effect=ProcessLookupError;p.kill_tree(child)
        self.assertEqual(kill.call_count,2);child.wait.assert_called_once()

    def test_term_and_kill_errors_fail_closed(self):
        for errors in ([PermissionError(),None],[None,PermissionError()]):
            child=self.child()
            with self.subTest(errors=errors),self.fixture(child) as (_,kill,_):
                kill.side_effect=errors
                with self.assertRaises(p.CleanupUnconfirmed):p.kill_tree(child)
                self.assertEqual(kill.call_count,2)

    def test_failed_reap_is_bounded_and_never_resignals(self):
        for error in (subprocess.TimeoutExpired('mock',.4),ChildProcessError(),InterruptedError(),KeyboardInterrupt(),RuntimeError()):
            child=self.child();calls=[]
            def wait(*args,**kwargs):calls.append((args,dict(kwargs)));raise error
            child.wait.side_effect=wait
            with self.subTest(error=type(error).__name__),self.fixture(child) as (_,kill,_):
                with self.assertRaises(p.CleanupUnconfirmed):p.kill_tree(child)
                self.assertEqual(kill.call_count,2)
            self.assertEqual(calls,[((),{'timeout':.4})])
            child.stdout.close.assert_called_once();child.stderr.close.assert_called_once()
            child.kill.assert_not_called()

    def test_surviving_or_uninspectable_group_rejects_cleanup(self):
        for denied in (False,True):
            child=self.child()
            with self.subTest(denied=denied),self.fixture(child) as (_,kill,exists),patch.object(p.time,'monotonic',side_effect=[0,0,1]):
                exists.side_effect=PermissionError() if denied else None;exists.return_value=True
                with self.assertRaises(p.CleanupUnconfirmed):p.kill_tree(child)
            self.assertEqual(kill.call_count,2)

    def test_interrupted_grace_escalates_but_does_not_claim_cleanup(self):
        child=self.child()
        with self.fixture(child) as (_,kill,_),patch.object(p.time,'sleep',side_effect=KeyboardInterrupt):
            with self.assertRaises(p.CleanupUnconfirmed):p.kill_tree(child)
        self.assertEqual(kill.call_count,2);child.wait.assert_not_called()

    def test_pipe_failure_rejects_and_closes_other_pipe(self):
        child=self.child();child.stdout.close.side_effect=OSError()
        with self.fixture(child):
            with self.assertRaises(p.CleanupUnconfirmed):p.kill_tree(child)
        child.stderr.close.assert_called_once()

    def test_invalid_reap_results_cannot_confirm_cleanup(self):
        for code in (None,True,'0'):
            child=self.child();child.wait.side_effect=None;child.wait.return_value=code
            with self.subTest(code=code),self.fixture(child):
                with self.assertRaises(p.CleanupUnconfirmed):p.kill_tree(child)

    def test_ownership_loss_no_signal_or_wait(self):
        child=self.child()
        with self.fixture(child) as (observe,kill,_):
            observe.side_effect=p.CleanupUnconfirmed('lost')
            with self.assertRaises(p.CleanupUnconfirmed):p.kill_tree(child)
        kill.assert_not_called();child.wait.assert_not_called()

    def test_waitid_is_owned_nonblocking_nonreaping_and_handles_failure(self):
        child=self.child()
        with ExitStack() as stack:
            for key,value in [('P_PID',1),('WEXITED',2),('WNOHANG',4),('WNOWAIT',8)]:stack.enter_context(patch.object(p.os,key,value,create=True))
            wait=stack.enter_context(patch.object(p.os,'waitid',return_value=None,create=True))
            self.assertIsNone(p.observe_child(child));wait.assert_called_once_with(1,child.pid,14)
            for result in (SimpleNamespace(si_pid=1),):
                wait.return_value=result
                with self.assertRaises(p.CleanupUnconfirmed):p.observe_child(child)
            wait.side_effect=ChildProcessError()
            with self.assertRaises(p.CleanupUnconfirmed):p.observe_child(child)

    def test_nondefault_sigchld_prevents_spawn(self):
        with patch.object(p.os,'name','posix'),patch.object(p.os,'waitid',create=True),patch.object(p.os,'WNOWAIT',create=True),patch.object(p.os,'killpg',create=True),patch.object(p.signal,'SIGCHLD',17,create=True),patch.object(p.signal,'getsignal',return_value=signal.SIG_IGN),patch.object(p.subprocess,'Popen') as spawn:
            result=p.execute_process(['mock'],time.time()+5,lambda _:None)
        spawn.assert_not_called();self.assertEqual(result['status'],'failed')

    def test_no_cleanup_nonlinux_fallback(self):
        with patch.object(p.os,'name','nt'):
            with self.assertRaises(RuntimeError):p.execute_process(['mock'],time.time()+1,lambda _:None)

    def run_mock(self,observation=None,cancel=False,cleanup_error=False):
        child=self.child();selector=Mock();selector.get_map.return_value={};selector.select.return_value=[]
        observed=[]
        def observe(proc):observed.append(proc.returncode);return observation
        with ExitStack() as s:
            s.enter_context(patch.object(p.os,'name','posix'));s.enter_context(patch.object(p,'process_controls'))
            s.enter_context(patch.object(p.subprocess,'Popen',return_value=child))
            s.enter_context(patch.object(p.os,'set_blocking'))
            s.enter_context(patch.object(p.os,'CLD_EXITED',1,create=True))
            factory=s.enter_context(patch.object(p.selectors,'DefaultSelector'));factory.return_value.__enter__.return_value=selector
            s.enter_context(patch.object(p,'observe_child',side_effect=observe))
            cleanup=s.enter_context(patch.object(p,'kill_tree'))
            if cleanup_error:cleanup.side_effect=p.CleanupUnconfirmed()
            result=p.execute_process(['mock'],time.time()+2,lambda _:None,should_cancel=lambda:cancel)
        return result,child,observed,cleanup

    def test_execute_normal_observes_without_reaping_before_cleanup(self):
        result,child,observed,cleanup=self.run_mock(SimpleNamespace(si_code=1,si_status=0))
        self.assertEqual(result['status'],'completed');self.assertEqual(observed,[None])
        child.wait.assert_not_called();child.poll.assert_not_called();cleanup.assert_called_once_with(child)

    def test_cancel_runs_cleanup(self):
        result,child,observed,cleanup=self.run_mock(cancel=True)
        self.assertEqual(result['status'],'cancelled');cleanup.assert_called_once_with(child)

    def test_cleanup_exception_prevents_result(self):
        with self.assertRaises(p.CleanupUnconfirmed):self.run_mock(SimpleNamespace(si_code=1,si_status=0),cleanup_error=True)

    def test_invalid_timeout_mutants_fail_external_oracle(self):
        for value in (None,float('inf'),float('nan'),0,-1,True,'0.4'):
            child=self.child();calls=[]
            def wait(*args,**kwargs):calls.append((args,dict(kwargs)));raise subprocess.TimeoutExpired('mock',kwargs.get('timeout'))
            child.wait.side_effect=wait
            with self.subTest(value=value),self.fixture(child),patch.object(p,'REAP_SECONDS',value):
                with self.assertRaises(p.CleanupUnconfirmed):p.kill_tree(child)
            self.assertEqual(len(calls),1)
            v=calls[0][1]['timeout']
            valid=type(v) in (int,float) and 0<v<=.4 and math.isfinite(v)
            self.assertFalse(valid,'STOP: invalid timeout survived oracle')

    def test_removed_timeout_mutation_cannot_pass_order_oracle(self):
        tree=ast.parse(inspect.getsource(p.kill_tree));count=0
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='wait':
                node.keywords=[];count+=1
        self.assertEqual(count,1)
        local={};exec(compile(ast.fix_missing_locations(tree),'<mock-only-removed-timeout>','exec'),p.__dict__,local)
        child=self.child();calls=[]
        def wait(*args,**kwargs):calls.append((args,kwargs));raise subprocess.TimeoutExpired('mock',None)
        child.wait.side_effect=wait
        with self.fixture(child):
            with self.assertRaises(p.CleanupUnconfirmed):local['kill_tree'](child)
        self.assertEqual(calls,[((),{})]);self.assertNotEqual(calls,[((),{'timeout':.4})])

class NegativeControls(unittest.TestCase):
    def primary_result(self):
        result=unittest.TestResult()
        SupervisorSecurity('test_normal_signals_finish_before_only_reap').run(result)
        return result

    def test_invalid_timeout_values_make_primary_regression_fail(self):
        for value in (None,float('inf'),float('nan'),0,-1,True,'0.4',1.0):
            with self.subTest(value=value),patch.object(p,'REAP_SECONDS',value):
                result=self.primary_result()
            self.assertEqual(len(result.failures),1,'STOP: invalid timeout mutant survived')
            self.assertEqual(result.errors,[])

    @unittest.skipUnless(Path('artifacts/process-supervisor-repair/prior/lab_runner/process.py').is_file(),
                         'Historical process supervisor regression artifact excluded from checkout')
    def test_original_cleanup_fails_owned_child_regression(self):
        source=Path('artifacts/process-supervisor-repair/prior/lab_runner/process.py').read_text(encoding='utf-8-sig')
        tree=ast.parse(source)
        function=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='kill_tree')
        local={};exec(compile(ast.Module(body=[function],type_ignores=[]),'<archived-original>','exec'),p.__dict__,local)
        with patch.object(p,'kill_tree',local['kill_tree']):
            result=unittest.TestResult()
            SupervisorSecurity('test_original_already_reaped_defect_is_rejected_without_signals').run(result)
        self.assertEqual(len(result.failures),1,'STOP: original unsafe cleanup passed regression')
        self.assertEqual(result.errors,[])

    def test_removed_timeout_makes_primary_fail(self):
        tree=ast.parse(inspect.getsource(p.kill_tree))
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='wait':node.keywords=[]
        local={};exec(compile(ast.fix_missing_locations(tree),'<memory-only-mutant>','exec'),p.__dict__,local)
        with patch.object(p,'kill_tree',local['kill_tree']):result=self.primary_result()
        self.assertEqual(len(result.failures),1,'STOP: omitted timeout survived primary regression')
        self.assertEqual(result.errors,[])

    def test_closed_pipes_running_child_respects_deadline(self):
        case=SupervisorSecurity()
        with patch.object(p.time,'monotonic',side_effect=[0,0,0,3]):
            result,child,observed,cleanup=case.run_mock()
        self.assertEqual(result['status'],'timed_out');self.assertEqual(observed,[None])
        child.wait.assert_not_called();cleanup.assert_called_once_with(child)

class RunnerLedgerSecurity(unittest.TestCase):
    def execute_fixture(self,result=None,error=None,previous=None,previous_count=1):
        now=time.time()
        target={'id':'owned-loopback','ip':'127.0.0.1','network':'127.0.0.1/32',
                'declaration':'I own this isolated loopback service.', 'allowed_ports':[8765],
                'allowed_kinds':['tcp_ports'],'status':'approved','expires_at':now+100}
        experiment={'kind':'tcp_ports','ports':[8765],'duration_seconds':5}
        plan={'run_id':'mock','target':target,'experiment':experiment,'argv':nmap_argv(target,experiment)}
        payload={'operation':'execute','plan':plan,'approval':{'expires_at':now+90,'deadline':now+5,'plan_hash':digest(plan)}}
        path=Mock();path.exists.return_value=True;path.with_suffix.return_value.exists.return_value=False
        ledger=MagicMock();other=Mock();ledger.glob.return_value=[other]*previous_count if previous is not None else []
        state={};emitted=[]
        def write(path,value,exclusive=False):state.clear();state.update(value)
        def read(which):return dict(previous) if which is other else dict(state)
        fake_fcntl=SimpleNamespace(flock=Mock(),LOCK_EX=1,LOCK_NB=2)
        with ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules,{'fcntl':fake_fcntl}))
            stack.enter_context(patch.object(agent,'LEDGER',ledger))
            stack.enter_context(patch.object(agent,'run_path',return_value=path))
            stack.enter_context(patch.object(agent,'write_record',side_effect=write))
            stack.enter_context(patch.object(agent,'read_record',side_effect=read))
            stack.enter_context(patch.object(agent,'load_policy',return_value={'targets':{target['id']:target}}))
            stack.enter_context(patch.object(agent,'check_containment'))
            stack.enter_context(patch.object(agent,'Path',return_value=Mock(stat=Mock(return_value=SimpleNamespace(st_uid=0,st_mode=0o100755)))))
            stack.enter_context(patch.object(agent.os,'getxattr',return_value=b'',create=True))
            stack.enter_context(patch.object(agent.os,'O_NOFOLLOW',0,create=True))
            stack.enter_context(patch.object(agent.os,'open',return_value=101))
            stack.enter_context(patch.object(agent.os,'close'))
            execute=stack.enter_context(patch.object(agent,'execute_process',return_value=result,side_effect=error))
            stack.enter_context(patch.object(agent,'emit',side_effect=emitted.append))
            raised=None
            try:agent.dispatch(payload)
            except Exception as exc:raised=exc
        return state,emitted,raised,execute

    def test_cleanup_failure_keeps_ledger_nonterminal_and_emits_no_success(self):
        state,events,error,_=self.execute_fixture(error=p.CleanupUnconfirmed())
        self.assertIsInstance(error,p.CleanupUnconfirmed)
        self.assertIs(state['terminal'],False);self.assertIs(state['cleanup_confirmed'],False)
        self.assertEqual(state['status'],'stop_unconfirmed');self.assertEqual(events,[])

    def test_result_without_cleanup_proof_is_rejected(self):
        state,events,error,_=self.execute_fixture(result={'status':'completed'})
        self.assertIsInstance(error,ValueError);self.assertIs(state['terminal'],False);self.assertEqual(events,[])

    def test_unreconciled_previous_run_blocks_new_execution(self):
        state,events,error,execute=self.execute_fixture(previous={'terminal':True,'status':'interrupted'})
        self.assertIsInstance(error,ValueError);execute.assert_not_called()
        self.assertIs(state['terminal'],False);self.assertEqual(events,[])

    def test_ledger_review_is_bounded_and_never_dispatches_on_overflow(self):
        state,events,error,execute=self.execute_fixture(previous={'terminal':True,'cleanup_confirmed':True},previous_count=257)
        self.assertIsInstance(error,ValueError);self.assertIn('Ledger review limit',str(error))
        execute.assert_not_called();self.assertIs(state['terminal'],False)

    def test_success_requires_cleanup_proof(self):
        state,events,error,_=self.execute_fixture(result={'type':'result','status':'completed','cleanup_confirmed':True,'stdout':'','stderr':''})
        self.assertIsNone(error);self.assertIs(state['terminal'],True)
        self.assertIs(state['cleanup_confirmed'],True);self.assertEqual(len(events),1)

    def test_terminal_without_cleanup_proof_cannot_confirm_cancellation(self):
        path=Mock();path.exists.return_value=True
        with patch.object(agent,'run_path',return_value=path),patch.object(agent.os,'open',side_effect=FileExistsError),patch.object(agent.os,'O_NOFOLLOW',0,create=True),patch.object(agent,'read_record',return_value={'terminal':True,'status':'interrupted'}),patch.object(agent.time,'monotonic',side_effect=[0,0,4]),patch.object(agent.time,'sleep'),patch.object(agent,'emit') as emit:
            agent.dispatch({'operation':'cancel','run_id':'mock','expires_at':time.time()+10})
        self.assertIs(emit.call_args.args[0]['confirmed'],False)

if __name__=='__main__':unittest.main()

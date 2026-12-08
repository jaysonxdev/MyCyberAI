"""Security regression: verifier cleanup must remain bounded after a child stalls.

Mocked except an ordinary-user sleeping Python fixture: no nft, Kali or credentials.
Wait assertions run outside guard handlers; a failure blocks preparation.
"""
import json
import os
import queue
import stat
import struct
import subprocess
import sys
import threading
import time
import unittest
from contextlib import contextmanager, ExitStack
from types import SimpleNamespace
from unittest.mock import Mock, patch

from lab_runner import containment_service as guard
from guard_timeout_audit import assert_finite_wait_calls


class GuardCleanupPredeploymentTests(unittest.TestCase):
    def child(self,code=0):
        child=Mock(pid=424242,returncode=None)
        child.stdout.fileno.return_value=3;child.stderr.fileno.return_value=4
        def reap(**kwargs):
            child.returncode=code
            return code
        child.wait.side_effect=reap
        return child

    @contextmanager
    def fixture(self,child,raw=b'{"nftables":[]}'):
        executable=Mock();executable.stat.return_value=Mock(st_uid=0,st_mode=stat.S_IFREG|0o755)
        path=Mock();path.resolve.return_value=executable
        with ExitStack() as stack:
            stack.enter_context(patch.object(guard,'process_controls'))
            stack.enter_context(patch.object(guard,'Path',return_value=path))
            spawn=stack.enter_context(patch.object(guard.subprocess,'Popen',return_value=child))
            collect=stack.enter_context(patch.object(guard,'collect_nft',return_value=raw))
            stack.enter_context(patch.object(guard,'observe_child',return_value=None))
            kill=stack.enter_context(patch.object(guard.os,'killpg',create=True))
            stack.enter_context(patch.object(guard.signal,'SIGKILL',9,create=True))
            exists=stack.enter_context(patch.object(guard,'group_exists',return_value=False))
            stack.enter_context(patch.object(guard.time,'sleep'))
            yield spawn,collect,kill,exists

    def test_stalled_child_cleanup_never_uses_unbounded_wait(self):
        child=self.child()
        observed=[]

        def bounded_wait(*args, **kwargs):
            observed.append((args,dict(kwargs)))
            # Simulate failure only. No assertions can be swallowed by guard code.
            raise subprocess.TimeoutExpired('mock-fixed-nft-query', kwargs.get('timeout'))

        child.wait.side_effect = bounded_wait
        with self.fixture(child) as (spawn,collect,kill,_):
            collect.side_effect=TimeoutError('Mock query deadline')
            with self.assertRaises(guard.CleanupUnconfirmed):
                guard.read_nft()
            self.assertEqual(kill.call_count,2)
        assert_finite_wait_calls(observed) # Outside production exception handling.
        self.assertEqual(child.wait.call_count,1)
        child.stdout.close.assert_called_once();child.stderr.close.assert_called_once()
        self.assertEqual(spawn.call_args.args[0],
                         ['/usr/sbin/nft', '-j', '-nn', 'list', 'table', 'inet', 'mycyberai_lab_acceptance'])
        self.assertIs(spawn.call_args.kwargs['shell'], False)

    def test_normal_exit_verified_before_return_and_fixed_command(self):
        child=self.child()
        with self.fixture(child) as (spawn,_,kill,_):
            self.assertEqual(guard.read_nft(),{'nftables':[]})
            self.assertEqual([c.args for c in kill.call_args_list],[(child.pid,guard.signal.SIGTERM),(child.pid,guard.signal.SIGKILL)])
        child.wait.assert_called_once_with(timeout=guard.REAP_SECONDS)
        child.poll.assert_not_called()
        self.assertTrue(spawn.call_args.kwargs['start_new_session'])
        self.assertEqual(spawn.call_args.kwargs['env'],{'PATH':'/usr/sbin:/usr/bin:/bin','LC_ALL':'C'})

    def test_query_timeout_escalates_and_preserves_failure(self):
        child=self.child(-9)
        with self.fixture(child) as (_,collect,kill,_):
            collect.side_effect=TimeoutError('fixture')
            with self.assertRaises(TimeoutError):guard.read_nft()
            self.assertEqual(kill.call_args_list[-1].args,(child.pid,guard.signal.SIGKILL))
        child.wait.assert_called_once_with(timeout=guard.REAP_SECONDS)

    def test_term_failure_still_escalates_but_rejects_success(self):
        child=self.child()
        with self.fixture(child) as (_,_,kill,_):
            kill.side_effect=[PermissionError('fixture'),None]
            with self.assertRaises(guard.CleanupUnconfirmed):guard.read_nft()
            self.assertEqual(kill.call_count,2)
        child.wait.assert_called_once()

    def test_kill_failure_is_unconfirmed(self):
        child=self.child()
        with self.fixture(child) as (_,_,kill,_):
            kill.side_effect=[None,PermissionError('fixture')]
            with self.assertRaises(guard.CleanupUnconfirmed):guard.read_nft()

    def test_missing_group_does_not_skip_reaping(self):
        child=self.child()
        with self.fixture(child) as (_,_,kill,_):
            kill.side_effect=ProcessLookupError
            self.assertEqual(guard.read_nft(),{'nftables':[]})
        child.wait.assert_called_once_with(timeout=guard.REAP_SECONDS)

    def test_reaping_error_is_unconfirmed_and_both_pipes_close(self):
        child=self.child();child.wait.side_effect=ChildProcessError('fixture')
        with self.fixture(child):
            with self.assertRaises(guard.CleanupUnconfirmed):guard.read_nft()
        child.stdout.close.assert_called_once();child.stderr.close.assert_called_once()

    def test_group_still_alive_is_unconfirmed(self):
        child=self.child()
        with self.fixture(child) as (_,_,_,exists),patch.object(guard.time,'monotonic',side_effect=[0,0,1]):
            exists.return_value=True
            with self.assertRaises(guard.CleanupUnconfirmed):guard.read_nft()

    def test_group_permission_failure_is_unconfirmed(self):
        child=self.child()
        with self.fixture(child) as (_,_,_,exists):
            exists.side_effect=PermissionError('fixture')
            with self.assertRaises(guard.CleanupUnconfirmed):guard.read_nft()

    def test_pipe_close_failure_does_not_skip_other_pipe_or_allow_success(self):
        child=self.child();child.stdout.close.side_effect=OSError('fixture')
        with self.fixture(child):
            with self.assertRaises(guard.CleanupUnconfirmed):guard.read_nft()
        child.stderr.close.assert_called_once()

    def test_invalid_json_rejected_after_cleanup(self):
        child=self.child()
        with self.fixture(child,b'invalid'):
            with self.assertRaises(json.JSONDecodeError):guard.read_nft()
        child.wait.assert_called_once()

    def test_nonzero_exit_cannot_attest(self):
        with self.fixture(self.child(1)):
            with self.assertRaises(ValueError):guard.read_nft()

    def test_lost_child_identity_never_signals_a_reused_pid(self):
        child=self.child()
        with patch.object(guard,'observe_child',side_effect=guard.CleanupUnconfirmed('lost')),patch.object(guard.os,'killpg',create=True) as kill:
            with self.assertRaises(guard.CleanupUnconfirmed):guard.cleanup_child(child)
        kill.assert_not_called();child.wait.assert_not_called()
        child.stdout.close.assert_called_once();child.stderr.close.assert_called_once()

    def test_already_reaped_child_rejected(self):
        child=self.child();child.returncode=0
        with self.assertRaises(guard.CleanupUnconfirmed):guard.observe_child(child)

    def test_observation_is_nonblocking_and_does_not_reap(self):
        child=self.child()
        with patch.object(guard.os,'waitid',return_value=SimpleNamespace(si_pid=child.pid),create=True) as waitid,patch.object(guard.os,'P_PID',1,create=True),patch.object(guard.os,'WEXITED',2,create=True),patch.object(guard.os,'WNOHANG',4,create=True),patch.object(guard.os,'WNOWAIT',8,create=True):
            self.assertIsNotNone(guard.observe_child(child))
            waitid.assert_called_once_with(1,child.pid,2|4|8)
            waitid.side_effect=ChildProcessError('fixture')
            with self.assertRaises(guard.CleanupUnconfirmed):guard.observe_child(child)
        self.assertIsNone(child.returncode)

    def test_unexpected_child_reaping_handler_fails_before_spawn(self):
        with patch.object(guard.os,'name','posix'),patch.object(guard.os,'waitid',create=True),patch.object(guard.os,'WNOWAIT',create=True),patch.object(guard.os,'killpg',create=True),patch.object(guard.signal,'SIGCHLD',17,create=True),patch.object(guard.signal,'getsignal',return_value=guard.signal.SIG_IGN),patch.object(guard.subprocess,'Popen') as spawn:
            with self.assertRaises(RuntimeError):guard.read_nft()
        spawn.assert_not_called()

    def test_default_reaping_disposition_is_reinstalled_before_spawn(self):
        with patch.object(guard.os,'name','posix'),patch.object(guard.os,'waitid',create=True),patch.object(guard.os,'WNOWAIT',create=True),patch.object(guard.os,'killpg',create=True),patch.object(guard.signal,'SIGCHLD',17,create=True),patch.object(guard.signal,'getsignal',return_value=guard.signal.SIG_DFL),patch.object(guard.signal,'signal') as install:
            guard.process_controls()
            install.assert_called_once_with(17,guard.signal.SIG_DFL)

    def test_collector_with_closed_pipes_and_stalled_child_times_out(self):
        child=self.child();selector=Mock();selector.get_map.return_value={};selector.select.return_value=[]
        with patch.object(guard.selectors,'DefaultSelector') as factory,patch.object(guard.os,'set_blocking'),patch.object(guard,'observe_child',return_value=None),patch.object(guard.time,'monotonic',side_effect=[0,3]):
            factory.return_value.__enter__.return_value=selector
            with self.assertRaises(TimeoutError):guard.collect_nft(child,2)
        child.wait.assert_not_called();child.poll.assert_not_called()

    def test_collector_output_limit(self):
        child=self.child();selector=Mock();selector.get_map.return_value={1:1}
        selector.select.return_value=[(SimpleNamespace(fileobj=child.stdout),None)]
        with patch.object(guard.selectors,'DefaultSelector') as factory,patch.object(guard.os,'set_blocking'),patch.object(guard.os,'read',return_value=b'x'*8192),patch.object(guard.time,'monotonic',return_value=0):
            factory.return_value.__enter__.return_value=selector
            with self.assertRaisesRegex(ValueError,'output limit'):guard.collect_nft(child,2)

    def test_cleanup_failure_cannot_produce_positive_attestation(self):
        from lab_runner.protocol import digest
        policy={'isolated_lab':True,'targets':{}}
        request={'operation':'check','nonce':'a'*64,'policy_hash':digest(policy)}
        with patch.object(guard,'identity',return_value=(123,234)),patch.object(guard,'load_policy',return_value=policy),patch.object(guard.Path,'read_text',return_value='12345678-1234-1234-1234-123456789abc'),patch.object(guard,'read_nft',side_effect=guard.CleanupUnconfirmed),patch.object(guard,'verify_state') as verify:
            with self.assertRaises(guard.CleanupUnconfirmed):guard.answer(request,123,234)
        verify.assert_not_called()

    def test_socket_reply_is_negative_on_cleanup_failure(self):
        connection=Mock()
        connection.getsockopt.return_value=struct.pack('3i',123,234,345)
        connection.recv.side_effect=[b'{}',b'']
        with patch.object(guard.os,'getuid',return_value=0,create=True),patch.object(guard.os,'geteuid',return_value=0,create=True),patch.object(guard.os,'dup',return_value=77),patch.object(guard.socket,'SO_PEERCRED',17,create=True),patch.object(guard.socket,'socket',return_value=connection),patch.object(guard,'answer',side_effect=guard.CleanupUnconfirmed):
            self.assertEqual(guard.main(),0)
        payload=json.loads(connection.sendall.call_args.args[0])
        self.assertIs(payload['ok'],False)
        self.assertNotIn('rules_hash',payload)
        connection.close.assert_called_once()

    def test_stalled_local_python_fixture_uses_bounded_cleanup(self):
        # Real ordinary-user fixture only. Group signaling/observation are mocked
        # on Windows: this verifies kill/reap bounds, not Linux process-group behavior.
        child=subprocess.Popen([sys.executable,'-I','-B','-c',"import time; print('READY',flush=True); time.sleep(60)"],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            ready=queue.Queue();reader=threading.Thread(target=lambda:ready.put(child.stdout.readline()),daemon=True)
            reader.start();self.assertEqual(ready.get(timeout=2).strip(),b'READY');reader.join(timeout=.5)
            def send(pid,sig):
                if sig==9:child.kill() # Simulate ignored TERM, then actual fixture termination.
            start=time.monotonic()
            with patch.object(guard,'observe_child',return_value=None),patch.object(guard.os,'killpg',side_effect=send,create=True),patch.object(guard.signal,'SIGKILL',9,create=True),patch.object(guard,'group_exists',return_value=False):
                guard.cleanup_child(child)
            self.assertLess(time.monotonic()-start,2);self.assertIsNotNone(child.returncode)
        finally:
            if child.poll() is None:child.kill();child.wait(timeout=1)
            child.stdout.close();child.stderr.close()

    @unittest.skipUnless(os.name=='posix' and hasattr(os,'waitid'),'Linux group cleanup requires a separately available Linux test runtime')
    def test_linux_stalled_owned_group(self):
        guard.process_controls()
        child=subprocess.Popen([sys.executable,'-I','-B','-c','import time; time.sleep(60)'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        start=time.monotonic()
        try:
            with self.assertRaises(TimeoutError):guard.collect_nft(child,time.monotonic()+.2)
        finally:guard.cleanup_child(child)
        self.assertLess(time.monotonic()-start,2)


if __name__ == '__main__':
    unittest.main()

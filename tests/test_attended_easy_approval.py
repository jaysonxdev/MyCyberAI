"""Offline tests for the attended owner prompt and path selection."""
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
import io
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import test_attended_synthetic_activation as fixture
from mycyberai.kali_framework import attended_readonly as profiles
from mycyberai.kali_framework import attended_readonly_runner as readonly
from mycyberai.kali_framework import attended_runner as runner
from mycyberai.kali_framework.attended_activation import check_request
from mycyberai.kali_framework.native_systemd import NativeRefused
from mycyberai.tutor.contracts import canonical, digest


CODE = 'ABC234'
PROFILE = 'attended.readonly.uname.v1'


class EasyApproval(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture.ActivationTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.policy = self.fixture.policy
        self.policy.data['version'] = 1
        self.request = self.fixture.request
        self.path = self.policy.session(self.request) / 'request.json'
        self.path.write_text(canonical(self.request), encoding='utf-8')
        self.patch(runner, 'protected', side_effect=lambda path, *args, **kw: Path(path))
        self.patch(runner, 'private_dir')

    def patch(self, obj, name, **kwargs):
        patcher = patch.object(obj, name, **kwargs)
        result = patcher.start()
        self.addCleanup(patcher.stop)
        return result

    def use_readonly(self):
        self.policy.data['version'] = 2
        binary = self.policy.state / 'fixture-binary'
        binary.write_bytes(b'FIXTURE')
        self.policy.root = self.policy.state / 'source'
        self.policy.data['readonly'] = {'binaries': {
            argv[0]: hashlib.sha256(b'FIXTURE').hexdigest()
            for argv in profiles.PROFILES.values()
        }}
        self.patch(profiles, 'protected', return_value=binary)
        self.request['task']['plan'] = profiles.plan(self.policy, PROFILE)
        self.request['task']['plan_sha256'] = digest(self.request['task']['plan'])
        self.path.write_text(canonical(self.request), encoding='utf-8')

    @contextmanager
    def tty(self, answer, *, uid=0, euid=0, foreground=True, tty='/dev/tty2',
            isatty=True, elapsed=0, ready=True, code=CODE):
        with ExitStack() as stack:
            def mocked(obj, name, **kwargs):
                return stack.enter_context(patch.object(obj, name, **kwargs))

            mocked(os, 'getuid', return_value=uid)
            mocked(os, 'geteuid', return_value=euid, create=True)
            mocked(runner, 'foreground', return_value=foreground)
            mocked(runner.sys, 'stdin', **{'fileno.return_value': 0})
            mocked(os, 'isatty', return_value=isatty)
            mocked(os, 'ttyname', return_value=tty, create=True)
            mocked(os, 'tcgetpgrp', return_value=42, create=True)
            mocked(os, 'getpgrp', return_value=42, create=True)
            mocked(runner, 'new_code', return_value=code)
            mocked(runner, 'time', monotonic=MagicMock(side_effect=iter([0] + [elapsed] * 300)))
            mocked(runner.select, 'select', return_value=([99] if ready else [], [], []))
            opened = mocked(os, 'open', return_value=99)
            closed = mocked(os, 'close')
            written = mocked(os, 'write')
            read = mocked(os, 'read', side_effect=(bytes([byte]) for byte in answer))
            yield SimpleNamespace(open=opened, close=closed, write=written, read=read)

    def test_code_alphabet_and_draws(self):
        self.assertEqual(len(runner.CODE_ALPHABET), 31)
        self.assertEqual(len(set(runner.CODE_ALPHABET)), 31)
        self.assertFalse(set('0O1IL') & set(runner.CODE_ALPHABET))
        draws = {runner.new_code() for _ in range(200)}
        self.assertGreater(len(draws), 190)
        self.assertTrue(all(len(code) == 6 and set(code) <= set(runner.CODE_ALPHABET) for code in draws))

    def test_short_and_full_answers(self):
        for value in (CODE, CODE.lower(), 'a b c 2 3 4', digest(self.request)):
            with self.subTest(value=value), self.tty(f'APPROVE {value}\n'.encode()) as tty:
                runner.confirm_owner(self.request)
                tty.close.assert_called_once_with(99)
                message = tty.write.call_args.args[1].decode()
                self.assertIn(canonical(self.request) + '\n\n', message)
                self.assertIn('Type APPROVE ABC234 within 90 seconds, or cancel:', message)

    def test_wrong_codes_and_digests(self):
        full = digest(self.request)
        flipped = full[:-1] + ('0' if full[-1] != '0' else '1')
        for wrong in (full[:12], flipped, 'ZZZ999'):
            answer = f'APPROVE {wrong}\n'.encode() * 3
            with self.subTest(wrong=wrong), self.tty(answer) as tty:
                with self.assertRaisesRegex(NativeRefused, 'Owner approval refused'):
                    runner.confirm_owner(self.request)
                self.assertEqual(tty.read.call_count, len(answer))
                self.assertEqual([call.args[1] for call in tty.write.call_args_list[1:]], [
                    b'Code did not match. 2 tries left: ', b'Code did not match. 1 tries left: '])
                tty.close.assert_called_once_with(99)

    def test_two_wrong_then_right(self):
        with self.tty(b'APPROVE ZZZ999\nAPPROVE ZZZ999\nAPPROVE ABC234\n'):
            runner.confirm_owner(self.request)

    def test_code_is_per_prompt(self):
        with self.tty(b'APPROVE ABC234\n' * 3, code='ZZZ999'):
            with self.assertRaises(NativeRefused):
                runner.confirm_owner(self.request)

    def test_non_code_answer_cancels_immediately(self):
        for answer in (b'yes\n', b'\n', b'APPROVE\n', b'hello ABC234\n'):
            with self.subTest(answer=answer), self.tty(answer) as tty:
                with self.assertRaisesRegex(NativeRefused, 'Owner approval refused'):
                    runner.confirm_owner(self.request)
                self.assertEqual(tty.read.call_count, len(answer))
                tty.write.assert_called_once()

    def test_deadline_and_select_timeout(self):
        self.assertEqual(runner.CONFIRM_WINDOW, 90)
        answer = b'APPROVE ABC234\n'
        with self.tty(answer, elapsed=89):
            runner.confirm_owner(self.request)
        for options in ({'elapsed': 91}, {'ready': False}):
            with self.subTest(options=options), self.tty(answer, **options) as tty:
                with self.assertRaisesRegex(NativeRefused, 'Owner confirmation timed out'):
                    runner.confirm_owner(self.request)
                tty.read.assert_not_called()
                tty.close.assert_called_once_with(99)

    def test_retry_does_not_extend_deadline(self):
        wrong = b'APPROVE ZZZ999\n'
        with self.tty(wrong + b'APPROVE ABC234\n') as tty:
            runner.time.monotonic.side_effect = [0] + [89] * (len(wrong) + 1) + [91]
            with self.assertRaisesRegex(NativeRefused, 'Owner confirmation timed out'):
                runner.confirm_owner(self.request)
            self.assertEqual(tty.read.call_count, len(wrong))

    def test_overlong_and_eof_cancel(self):
        with self.tty(b'x' * 120 + b'\n') as tty:
            with self.assertRaisesRegex(NativeRefused, 'Owner confirmation cancelled'):
                runner.confirm_owner(self.request)
            self.assertEqual(tty.read.call_count, 81)
        with self.tty(b'') as tty:
            tty.read.side_effect = None
            tty.read.return_value = b''
            with self.assertRaisesRegex(NativeRefused, 'Owner confirmation cancelled'):
                runner.confirm_owner(self.request)

    def test_root_and_foreground_before_prompt(self):
        for options in ({'uid': 1000}, {'euid': 1000}, {'foreground': False}):
            with self.subTest(options=options), self.tty(b'', **options) as tty:
                with self.assertRaisesRegex(NativeRefused, 'Foreground root-owner session required'):
                    runner.confirm_owner(self.request)
                tty.open.assert_not_called()
                tty.write.assert_not_called()

    def test_readonly_requires_local_vt(self):
        self.use_readonly()
        for options in ({'tty': '/dev/pts/3'}, {'isatty': False}):
            with self.subTest(options=options), self.tty(b'', **options) as tty:
                with self.assertRaisesRegex(NativeRefused, 'Foreground root-owner session required'):
                    runner.confirm_owner(self.request)
                tty.write.assert_not_called()
        with self.tty(b'APPROVE ABC234\n', tty='/dev/tty12') as tty:
            runner.confirm_owner(self.request)
            tty.open.assert_called_once()
            self.assertEqual(tty.open.call_args.args[0], '/dev/tty')
            tty.write.assert_called_once()

    def test_summary(self):
        self.assertIn('fixed synthetic test job echo', runner.summary(self.request))
        self.use_readonly()
        first, second = runner.summary(self.request).splitlines()
        self.assertIn('/usr/bin/uname -a', first)
        self.assertIn('read-only, no network', first)
        self.assertIn(self.request['host']['boot'][:8], second)
        self.assertIn(digest(self.request)[:12] + '...', second)

    def test_summary_sanitizes_and_bounds_each_field(self):
        self.request['task']['plan']['argv'] = ['x' * 125, '\x1b\x07\r\n', 'é']
        self.request['host'] = {'boot': 'a\x1bb\rc\nd\x07rest'}
        result = runner.summary(self.request)
        self.assertIn('x' * 120 + ' ???? ?', result)
        self.assertNotIn('x' * 121, result)
        self.assertIn('boot a?b?c?d?', result)
        self.assertEqual(result.count('\n'), 1)
        self.assertTrue(all(char not in result for char in '\x1b\x07\r'))

    def test_malformed_summary(self):
        for value in ({}, {'task': None}, {'task': {'plan': {'argv': 5}}}, [], object()):
            with self.subTest(value=value):
                self.assertEqual(len(runner.summary(value).splitlines()), 2)

    @contextmanager
    def signing(self):
        approval_dir = self.policy.approvals
        root = MagicMock()
        root.resolve.return_value = root
        root.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
        root.parents = ()
        root.__truediv__.side_effect = approval_dir.__truediv__
        def write(path, value, *, mode):
            with path.open('x', encoding='utf-8') as stream:
                stream.write(canonical(value))

        with (patch.object(self.policy, 'approvals', root),
              patch.object(runner, 'OpenSSL', return_value=SimpleNamespace(
                  sign=lambda message, key: self.fixture.crypto.sign(message))),
              patch.object(runner, 'write_new', side_effect=write),
              patch.object(runner, 'time', time=self.fixture.clock)):
            yield approval_dir

    def test_tampered_request_refuses_before_prompt(self):
        self.request['task']['plan']['argv'].append('changed')
        self.path.write_text(canonical(self.request), encoding='utf-8')
        with self.signing() as output, patch.object(runner, 'confirm_owner') as prompt:
            with self.assertRaises(NativeRefused):
                runner.sign(self.policy, self.path, 'fixture-key')
            prompt.assert_not_called()
            self.assertEqual(list(output.iterdir()), [])

    def test_full_digest_signature_and_expiry(self):
        self.use_readonly()
        with self.signing(), patch.object(runner, 'confirm_owner') as prompt:
            approval = runner.sign(self.policy, self.path, 'fixture-key')
        prompt.assert_called_once_with(self.request)
        envelope = runner.read_json(approval)
        body = envelope['body']
        self.assertEqual(body['request_sha256'], digest(self.request))
        self.assertEqual(len(body['request_sha256']), 64)
        validity = body['expires_at'] - body['issued_at']
        self.assertGreater(validity, 30)
        self.assertLessEqual(validity, runner.APPROVAL_VALIDITY)
        self.assertLess(runner.APPROVAL_VALIDITY, 60)
        self.assertEqual(runner.APPROVAL_VALIDITY, 55)
        activation = self.fixture.provider(envelope=envelope)
        self.assertEqual(activation.verify(), body)
        self.fixture.clock.value = body['issued_at'] + 40
        self.assertEqual(activation.verify(), body)
        self.fixture.clock.value = body['issued_at'] + runner.APPROVAL_VALIDITY + 1
        with self.assertRaisesRegex(NativeRefused, 'Approval expired'):
            activation.verify()

    def test_sign_clamps_expiry_to_task_deadline(self):
        self.fixture.clock.value = self.request['task']['deadline'] - 10
        with self.signing(), patch.object(runner, 'confirm_owner'):
            approval = runner.sign(self.policy, self.path, 'fixture-key')
        self.assertEqual(runner.read_json(approval)['body']['expires_at'], self.request['task']['deadline'])

    def test_refused_confirmation_writes_nothing(self):
        with self.signing() as output, patch.object(runner, 'confirm_owner', side_effect=NativeRefused):
            with self.assertRaises(NativeRefused):
                runner.sign(self.policy, self.path, 'fixture-key')
            self.assertEqual(list(output.iterdir()), [])

    def test_change_during_review_writes_nothing(self):
        changed = deepcopy(self.request)
        changed['task']['deadline'] -= 1
        def change(request):
            self.path.write_text(canonical(changed), encoding='utf-8')

        with self.signing() as output, patch.object(runner, 'confirm_owner', side_effect=change):
            with self.assertRaisesRegex(NativeRefused, 'Request changed during review'):
                runner.sign(self.policy, self.path, 'fixture-key')
            self.assertEqual(list(output.iterdir()), [])

    def test_store_lifetime(self):
        plan = self.request['task']['plan']
        store = self.fixture.tasks
        default = store.create(plan)
        self.assertEqual(default['deadline'] - default['created'], 120)
        for lifetime in (120, 300):
            with self.subTest(lifetime=lifetime):
                task = store.create(plan, lifetime=lifetime)
                self.assertEqual(task['deadline'] - task['created'], lifetime)
        for lifetime in (300.5, 301, 0, -5, '300', True):
            with self.subTest(lifetime=lifetime), self.assertRaises(ValueError):
                store.create(plan, lifetime=lifetime)

    def test_synthetic_and_readonly_lifetime_bounds(self):
        task = self.request['task']
        self.assertEqual(check_request(self.policy, self.request), 'echo')
        task['deadline'] = task['created'] + 121
        with self.assertRaisesRegex(NativeRefused, 'Task lifetime bound'):
            check_request(self.policy, self.request)
        self.use_readonly()
        for lifetime in (300, 120, 301, 0):
            with self.subTest(lifetime=lifetime):
                task['deadline'] = task['created'] + lifetime
                if lifetime in (300, 120):
                    self.assertEqual(check_request(self.policy, self.request), PROFILE)
                else:
                    with self.assertRaisesRegex(NativeRefused, 'Task lifetime bound'):
                        check_request(self.policy, self.request)

    def test_prepare_creates_300_second_readonly_task(self):
        self.use_readonly()
        def write(path, request):
            path.write_text(canonical(request), encoding='utf-8')

        with (patch.object(readonly, 'foreground', return_value=True),
              patch.object(readonly, 'write_new', side_effect=write)):
            path = readonly.prepare(self.policy, PROFILE)
        request = runner.load_request(self.policy, path)
        self.assertEqual(check_request(self.policy, request), PROFILE)
        self.assertEqual(request['task']['deadline'] - request['task']['created'], 300)

    def stamp(self, path, second):
        stamp = second * 1_000_000_000
        os.utime(path, ns=(stamp, stamp))

    def test_latest_request_newest_tie_none(self):
        other = self.policy.state / 'session-other' / 'request.json'
        other.parent.mkdir()
        other.touch()
        self.stamp(self.path, 1_700_000_000)
        self.stamp(other, 1_700_000_001)
        self.assertEqual(runner.latest_request(self.policy), other)
        self.stamp(other, 1_700_000_000)
        with self.assertRaises(NativeRefused):
            runner.latest_request(self.policy)
        other.unlink()
        self.path.unlink()
        other.mkdir()
        with self.assertRaises(NativeRefused):
            runner.latest_request(self.policy)

    def approval_path(self, suffix):
        return self.policy.approvals / (self.request['task']['id'] + '-' + suffix + '.json')

    def test_latest_approval_ignores_other_tasks_and_refuses_missing_or_tied(self):
        unrelated = self.policy.approvals / 'other-task-newer.json'
        unrelated.touch()
        with self.assertRaises(NativeRefused):
            runner.latest_approval(self.policy, self.path)
        a, b = self.approval_path('a'), self.approval_path('b')
        for path in (a, b):
            path.touch()
            self.stamp(path, 1_700_000_000)
        with self.assertRaises(NativeRefused):
            runner.latest_approval(self.policy, self.path)
        self.stamp(a, 1_700_000_001)
        self.assertEqual(runner.latest_approval(self.policy, self.path), a)

    def test_latest_approval_ignores_directory(self):
        self.approval_path('directory').mkdir()
        with self.assertRaises(NativeRefused):
            runner.latest_approval(self.policy, self.path)

    def test_latest_approval_ignores_symlink(self):
        target = self.policy.approvals / 'other-task.json'
        target.touch()
        try:
            self.approval_path('link').symlink_to(target)
        except OSError as exc:
            if os.name == 'nt' and getattr(exc, 'winerror', None) in (5, 1314):
                self.skipTest('Windows sandbox disallows creating symlinks')
            raise
        with self.assertRaises(NativeRefused):
            runner.latest_approval(self.policy, self.path)

    def cli(self, args, status):
        argv = ['runner', '--policy', 'fixture', '--policy-sha256', 'fixture', *args]
        with (patch.object(sys, 'argv', argv), patch.object(sys, 'platform', 'linux'),
              patch.object(os, 'umask'), patch.object(runner.Policy, 'load', return_value=self.policy),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as stderr):
            if status is None:
                runner.main()
            else:
                with self.assertRaises(SystemExit) as exc:
                    runner.main()
                self.assertEqual(exc.exception.code, status)
                if status == 1:
                    self.assertIn('REFUSED: NativeRefused;', stderr.getvalue())

    def test_run_cli_latest_and_explicit(self):
        self.use_readonly()
        approval = self.approval_path('selected')
        approval.touch()
        with patch.object(readonly, 'run', AsyncMock(return_value=0)) as run:
            self.cli(['run', '--latest'], 0)
            run.assert_awaited_once_with(self.policy, self.path, approval)
            run.reset_mock()
            self.cli(['run', '--request', 'X', '--approval', 'Y'], 0)
            run.assert_awaited_once_with(self.policy, 'X', 'Y')

    def test_run_cli_refusals(self):
        self.policy.data['version'] = 2
        with patch.object(readonly, 'run') as run:
            for args, status in (
                (['--latest', '--approval', 'Y'], 1),
                (['--latest', '--request', 'X'], 2),
                ([], 2),
                (['--request', 'X'], 1),
            ):
                with self.subTest(args=args):
                    self.cli(['run', *args], status)
            run.assert_not_called()

    def test_sign_cli_selectors_and_key(self):
        self.policy.data['version'] = 2
        with patch.object(runner, 'sign') as sign:
            self.cli(['sign', '--latest', '--key', 'K'], None)
            sign.assert_called_once_with(self.policy, self.path, 'K')
            sign.reset_mock()
            self.cli(['sign', '--request', 'X', '--key', 'K'], None)
            sign.assert_called_once_with(self.policy, 'X', 'K')
            sign.reset_mock()
            for args in (['--key', 'K'], ['--latest'], ['--latest', '--request', 'X', '--key', 'K']):
                with self.subTest(args=args):
                    self.cli(['sign', *args], 2)
            sign.assert_not_called()

    def test_cleanup_cli(self):
        with patch.object(runner, 'execute', AsyncMock(return_value=0)) as execute:
            for args in (['--request', 'X'], ['--approval', 'Y'], ['--latest']):
                with self.subTest(args=args):
                    self.cli(['cleanup', *args], 2)
            self.cli(['cleanup', '--request', 'X', '--approval', 'Y'], 0)
            execute.assert_awaited_once_with(self.policy, 'X', 'Y', cleanup=True)
            execute.reset_mock()
            self.policy.data['version'] = 2
            self.cli(['cleanup', '--request', 'X', '--approval', 'Y'], 1)
            execute.assert_not_called()

    def test_v1_rejects_latest_without_dispatch(self):
        with (patch.object(runner, 'execute') as execute, patch.object(runner, 'sign') as sign,
              patch.object(runner, 'latest_request') as lookup):
            self.cli(['run', '--latest'], 1)
            self.cli(['sign', '--latest', '--key', 'K'], 1)
            execute.assert_not_called()
            sign.assert_not_called()
            lookup.assert_not_called()

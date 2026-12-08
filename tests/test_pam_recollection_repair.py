"""Offline disposable files only; never open the host's PAM directory."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1] / 'artifacts/gate-a-access'


def load(path):
    spec = importlib.util.spec_from_file_location('pam_fixture', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PamRepair(unittest.TestCase):
    def setUp(self):
        target = BASE / 'pam_control_recollection.py'
        if not target.is_file():
            raise unittest.SkipTest('Historical PAM recollection script excluded from checkout: pam_control_recollection.py')
        self.m = load(target)

    def test_all_unsupported_controls(self):
        controls = [chr(n) for n in range(32) if n not in (9, 10, 13)]
        controls += [chr(n) for n in range(127, 160)] + ['\u2028', '\u2029', '\r']
        for control in controls:
            with self.subTest(code=ord(control)), self.assertRaises(self.m.Stop):
                self.m.parse('sshd', 'auth required pam_unix.so hidden=x' + control + 'account required pam_permit.so\n')

    def test_prior_parser_fails_separator_regressions(self):
        prior = load(BASE / 'pam-recollection-repair/prior/pam_control_recollection.py')
        for separator in ('\v', '\f', '\x1e'):
            text = 'auth required pam_unix.so hidden=x' + separator + 'account required pam_permit.so\n'
            self.assertEqual(len(prior.parse('sshd', text)), 3)
            with self.assertRaises(self.m.Stop):
                self.m.parse('sshd', text)

    def test_physical_lf_crlf_order(self):
        for end in ('\n', '\r\n'):
            rows = self.m.parse('sshd', end.join(('# comment', '', 'auth [success=1 default=ignore] pam_unix.so token=PRIVATE', '@include common-auth', 'session substack common-session', '')))
            self.assertTrue(rows[1].startswith('3 auth [success=1 default=ignore] pam_unix.so'))
            self.assertEqual(rows[2], '4 INCLUDE common-auth')
            self.assertTrue(rows[3].startswith('5 session substack common-session'))
            self.assertNotIn('PRIVATE', '\n'.join(rows))

    def with_file(self, data, action):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'disposable'
            p.write_bytes(data)
            fd = os.open(p, os.O_RDONLY | getattr(os, 'O_BINARY', 0))
            try:
                native_fstat = os.fstat
                def modeled_metadata(handle):
                    s = native_fstat(handle)
                    fields = {k: getattr(s, k) for k in ('st_dev', 'st_ino', 'st_gid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')}
                    fields.update(st_uid=0, st_mode=0o100644)
                    return types.SimpleNamespace(**fields)
                # Windows ACLs are not POSIX modes. Model only that policy input;
                # bytes, size, identities and changes still come from real files.
                with patch.object(self.m.os, 'fstat', side_effect=modeled_metadata):
                    action(fd, p)
            finally:
                os.close(fd)

    def test_real_read_and_exact_limit(self):
        for count in (0, 32768):
            self.with_file(b'x' * count, lambda fd, p: self.assertEqual(len(self.m.read_source(fd, self.m.signature(os.fstat(fd)))), count))

    def test_real_oversized_read(self):
        def action(fd, p):
            with self.assertRaisesRegex(self.m.Stop, 'SOURCE_SIZE_LIMIT'):
                self.m.read_source(fd, self.m.signature(os.fstat(fd)))
        self.with_file(b'x' * 32769, action)

    def test_real_bad_encoding_and_malformed_file(self):
        def action(fd, p):
            with self.assertRaises(UnicodeError):
                self.m.read_source(fd, self.m.signature(os.fstat(fd)))
        self.with_file(b'\xff', action)
        def malformed(fd, p):
            with self.assertRaises(self.m.Stop):
                self.m.parse('sshd', self.m.read_source(fd, self.m.signature(os.fstat(fd))))
        self.with_file(b'auth [success=] pam_unix.so\n', malformed)

    def test_short_read_rejected(self):
        def action(fd, p):
            with patch.object(self.m.os, 'read', return_value=b''), self.assertRaisesRegex(self.m.Stop, 'SHORT_READ'):
                self.m.read_source(fd, self.m.signature(os.fstat(fd)))
        self.with_file(b'disposable', action)

    def test_real_change_after_snapshot(self):
        def action(fd, p):
            expected = self.m.signature(os.fstat(fd))
            with p.open('ab') as f:
                f.write(b'changed')
            with self.assertRaisesRegex(self.m.Stop, 'CONCURRENT_CHANGE'):
                self.m.read_source(fd, expected)
        self.with_file(b'original', action)

    def test_metadata_policy(self):
        for mode, owner in ((0o100666, 0), (0o104755, 0), (0o100644, 12345), (0o040755, 0), (0o120777, 0)):
            with self.subTest(mode=mode, owner=owner), self.assertRaises(self.m.Stop):
                self.m.trusted(types.SimpleNamespace(st_mode=mode, st_uid=owner), False)

    def fixture_collect(self, change=None):
        """Real temporary reads/stats; emulate only dir_fd routing on Windows.

        Fixture root ownership is modeled; this is not a Linux kernel race test.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pam = root / 'etc/pam.d'
            pam.mkdir(parents=True)
            for name in self.m.NAMES:
                (pam / name).write_bytes(b'auth required pam_unix.so hidden=PRIVATE\n')
            if change:
                change(pam)
            paths = {}
            proxy = types.SimpleNamespace(**{n: getattr(os, n) for n in ('O_RDONLY', 'read', 'close')})
            proxy.O_NONBLOCK = getattr(os, 'O_NONBLOCK', 0)
            proxy.O_DIRECTORY = getattr(os, 'O_DIRECTORY', 0)
            proxy.O_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
            # Directory descriptors are real on Linux, modeled handles on Windows.
            fake_dirs = {}
            def resolve(name, parent):
                return root if name == '/' else paths[parent] / name
            def metadata(s):
                fields = {k: getattr(s, k) for k in ('st_dev', 'st_ino', 'st_mode', 'st_gid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')}
                fields['st_uid'] = 0
                fields['st_mode'] &= ~0o6022
                # Windows path/handle ctime can disagree during lazy updates.
                # Model this field consistently; Linux ctime checks unverified.
                if os.name == 'nt':
                    fields['st_ctime_ns'] = 0
                return types.SimpleNamespace(**fields)
            def opened(name, flags, dir_fd=None):
                p = resolve(name, dir_fd)
                if p.is_symlink():
                    raise OSError('fixture nofollow rejection')
                if p.is_dir() and os.name == 'nt':
                    fd = -100 - len(fake_dirs)
                    fake_dirs[fd] = p
                else:
                    fd = os.open(p, flags | getattr(os, 'O_BINARY', 0))
                paths[fd] = p
                return fd
            def close(fd):
                if fd not in fake_dirs:
                    os.close(fd)
            proxy.open = opened
            proxy.close = close
            proxy.stat = lambda name, dir_fd=None, follow_symlinks=False: metadata(os.lstat(resolve(name, dir_fd)))
            proxy.fstat = lambda fd: metadata(os.lstat(fake_dirs[fd]) if fd in fake_dirs else os.fstat(fd))
            with patch.object(self.m, 'os', proxy):
                return self.m.collect()

    def test_full_real_fixture_collection(self):
        text = self.fixture_collect()
        self.assertEqual(text.count('PAM_CONTROL_SOURCE '), 6)
        self.assertNotIn('PRIVATE', text)

    def test_full_fixture_output_limit(self):
        def large(p):
            for name in self.m.NAMES:
                (p / name).write_bytes(b'auth required pam_unix.so\n' * 800)
        with self.assertRaisesRegex(self.m.Stop, 'OUTPUT_SIZE_LIMIT'):
            self.fixture_collect(large)

    def test_open_descriptor_rejects_other_file_snapshot(self):
        def action(fd, p):
            other = p.with_name('replacement')
            other.write_bytes(b'other')
            expected = self.m.signature(os.stat(other))
            with self.assertRaisesRegex(self.m.Stop, 'CONCURRENT_CHANGE'):
                self.m.read_source(fd, expected)
        self.with_file(b'original', action)

    def test_collect_missing_type_oversized_malformed(self):
        def directory(p):
            (p / 'sshd').unlink()
            (p / 'sshd').mkdir()
        for change in (lambda p: (p / 'sshd').unlink(), directory,
                       lambda p: (p / 'sshd').write_bytes(b'x' * 32769),
                       lambda p: (p / 'sshd').write_bytes(b'auth [bad] pam_unix.so\n')):
            with self.subTest(change=change), self.assertRaises((self.m.Stop, OSError)):
                self.fixture_collect(change)

    def test_partial_collection_never_published(self):
        out = io.StringIO()
        def failure():
            return self.fixture_collect(lambda p: (p / 'common-password').write_bytes(b'malformed'))
        with patch.object(self.m, 'collect', side_effect=failure), contextlib.redirect_stdout(out):
            self.assertEqual(self.m.main(), 2)
        self.assertNotIn('PAM_CONTROL_SOURCE', out.getvalue())
        self.assertNotIn('collection=COMPLETE', out.getvalue())
        self.assertIn('PAM_CONTROL_STOP', out.getvalue())

    def test_real_fixture_symlink(self):
        def symlink(p):
            (p / 'sshd').unlink()
            try:
                (p / 'sshd').symlink_to(p / 'common-auth')
            except OSError as exc:
                raise unittest.SkipTest('Native symlink creation unavailable: ' + type(exc).__name__)
        with self.assertRaises((self.m.Stop, OSError)):
            self.fixture_collect(symlink)


if __name__ == '__main__':
    unittest.main()

"""Offline tests for docs/arch-b-attended-readonly/ro-all.sh (Task A).

Runs static contract checks unconditionally and exercises the bash wrapper
against a disposable stub ro.sh in a temporary directory when a POSIX bash
shell is available. Never contacts a VM, network, or /root/s2e/ro.sh.
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RO_ALL = ROOT / 'docs' / 'arch-b-attended-readonly' / 'ro-all.sh'
EXPECTED_TOOLS = ('strings', 'file', 'sha256sum', 'exiftool')


def find_bash():
    for candidate in (
        os.environ.get('MYCYBERAI_TEST_BASH'),
        r'C:\Program Files\Git\bin\bash.exe',
        '/bin/bash',
        '/usr/bin/bash',
    ):
        if candidate and Path(candidate).is_file():
            return candidate
    found = shutil.which('bash')
    return found if found and 'system32' not in found.lower() else None


BASH = find_bash()


class RoAllStaticTests(unittest.TestCase):
    def test_script_exists_and_uses_bash_with_lf_endings(self):
        self.assertTrue(RO_ALL.is_file(), 'ro-all.sh must exist')
        raw = RO_ALL.read_bytes()
        self.assertNotIn(b'\r', raw, 'ro-all.sh must use LF line endings')
        text = raw.decode('utf-8')
        first_line = text.splitlines()[0]
        self.assertIn('bash', first_line)
        self.assertTrue(first_line.startswith('#!'))

    def test_documents_missing_repo_ro_sh_and_calls_root_s2e_ro_sh(self):
        text = RO_ALL.read_text(encoding='utf-8')
        self.assertIn('/root/s2e/ro.sh', text)
        self.assertIn('not', text)
        self.assertIn('checked into this repository', text)
        self.assertIn('prep TOOL -> sign -> run -> check TOOL', text)

    def test_covers_exact_four_tools_in_order(self):
        text = RO_ALL.read_text(encoding='utf-8')
        match = re.search(r'TOOLS=\(([^)]+)\)', text)
        self.assertIsNotNone(match, 'TOOLS array must be declared')
        self.assertEqual(tuple(match.group(1).split()), EXPECTED_TOOLS)

    def test_calls_exact_subcommands_and_never_shares_or_pipes_approval(self):
        text = RO_ALL.read_text(encoding='utf-8')
        body_lines = [
            line for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith('#')
        ]
        body = '\n'.join(body_lines)
        for step in ('"$RO_SH" prep "$tool"', '"$RO_SH" sign', '"$RO_SH" run', '"$RO_SH" check "$tool"'):
            self.assertIn(step, body)
        self.assertLess(body.index('"$RO_SH" prep "$tool"'), body.index('"$RO_SH" sign'))
        self.assertLess(body.index('"$RO_SH" sign'), body.index('"$RO_SH" run'))
        self.assertLess(body.index('"$RO_SH" run'), body.index('"$RO_SH" check "$tool"'))
        # Never pipe automated approval into sign or reuse an approval.
        self.assertNotIn('APPROVE', body)
        self.assertNotIn('yes |', body)
        self.assertNotIn('<<<', body)

    def test_no_privilege_escalation_network_or_file_writes(self):
        body = '\n'.join(
            line for line in RO_ALL.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.lstrip().startswith('#')
        )
        for forbidden in ('sudo', 'doas', 'pkexec', 'chown', 'chmod', 'curl', 'wget', 'ssh ', 'scp ', 'nc ', 'ping '):
            self.assertNotIn(forbidden, body)
        self.assertFalse(re.search(r'\bsu\b', body))
        # No stdout redirection to files (only >&2 for stderr errors is allowed).
        for line in body.splitlines():
            stripped = line.strip()
            if '>' in stripped:
                self.assertIn('>&2', stripped, f'Unexpected redirection in line: {stripped}')

    def test_prints_pass_fail_table_and_stops_on_first_fail(self):
        body = '\n'.join(
            line for line in RO_ALL.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.lstrip().startswith('#')
        )
        self.assertIn('print_table', body)
        self.assertIn('PASS', body)
        self.assertIn('FAIL', body)
        self.assertGreaterEqual(body.count('break'), 4)


@unittest.skipUnless(BASH, 'no POSIX shell available')
class RoAllBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.log = self.dir / 'calls.log'
        self.count = self.dir / 'count.txt'
        self.count.write_text('0\n', encoding='utf-8')
        self.stub = self.dir / 'ro.sh'
        self.stub.write_text(
            '#!/usr/bin/env bash\n'
            'set -u\n'
            'n=$(cat "$RO_COUNT_FILE")\n'
            'n=$((n + 1))\n'
            'printf "%s\\n" "$n" > "$RO_COUNT_FILE"\n'
            'printf "%s\\n" "$*" >> "$RO_LOG_FILE"\n'
            'if [ "${RO_FAIL_CALL:-0}" -eq "$n" ]; then\n'
            '    exit "${RO_FAIL_CODE:-1}"\n'
            'fi\n'
            'exit 0\n',
            encoding='utf-8',
            newline='\n',
        )
        self.stub.chmod(0o755)

    def run_ro_all(self, *args, fail_call=0, fail_code=1, ro_sh=None, mock_terminal=True):
        env = dict(
            os.environ,
            RO_SH=(ro_sh or self.stub).as_posix(),
            RO_LOG_FILE=self.log.as_posix(),
            RO_COUNT_FILE=self.count.as_posix(),
            RO_FAIL_CALL=str(fail_call),
            RO_FAIL_CODE=str(fail_code),
        )
        # Mock only the wrapper's terminal check when running the disposable stub.
        command = [BASH, '-e']
        if mock_terminal:
            command += ['-c', 'test() { builtin test "$*" = "-t 0" || builtin test "$@"; }; f=$1; shift; source "$f" "$@"', 'bash']
        return subprocess.run(
            [*command, RO_ALL.as_posix(), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )

    def test_bash_syntax_check_passes(self):
        done = subprocess.run([BASH, '-n', RO_ALL.as_posix()], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_all_four_tools_pass_in_exact_order_with_per_tool_sign(self):
        done = self.run_ro_all()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        calls = self.log.read_text(encoding='utf-8').splitlines()
        expected_calls = [
            'prep strings', 'sign', 'run', 'check strings',
            'prep file', 'sign', 'run', 'check file',
            'prep sha256sum', 'sign', 'run', 'check sha256sum',
            'prep exiftool', 'sign', 'run', 'check exiftool',
        ]
        self.assertEqual(calls, expected_calls)
        self.assertEqual(calls.count('sign'), 4)
        for tool in EXPECTED_TOOLS:
            self.assertRegex(done.stdout, rf'(?m)^{tool}\s+PASS\b')
        self.assertNotIn('FAIL', done.stdout)

    def test_stops_on_first_fail_at_prep_sign_run_and_check(self):
        cases = (
            (5, 'prep file failed'),
            (6, 'sign failed'),
            (7, 'run failed'),
            (8, 'check file failed'),
        )
        for fail_call, detail in cases:
            with self.subTest(fail_call=fail_call, detail=detail):
                self.log.write_text('', encoding='utf-8')
                self.count.write_text('0\n', encoding='utf-8')
                done = self.run_ro_all(fail_call=fail_call, fail_code=7)
                self.assertNotEqual(done.returncode, 0)
                calls = self.log.read_text(encoding='utf-8').splitlines()
                self.assertEqual(len(calls), fail_call)
                self.assertRegex(done.stdout, r'(?m)^strings\s+PASS\b')
                self.assertRegex(done.stdout, r'(?m)^file\s+FAIL\b')
                self.assertIn(detail, done.stdout)
                self.assertRegex(done.stdout, r'(?m)^sha256sum\s+SKIP\b')
                self.assertRegex(done.stdout, r'(?m)^exiftool\s+SKIP\b')

    def test_missing_ro_sh_fails_closed_and_prints_table(self):
        done = self.run_ro_all(ro_sh=self.dir / 'does_not_exist.sh')
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('not found', done.stderr)
        for tool in EXPECTED_TOOLS:
            self.assertRegex(done.stdout, rf'(?m)^{tool}\s+FAIL\b')

    def test_unexpected_arguments_are_rejected(self):
        for args in (('strings',), ('--help', 'strings')):
            with self.subTest(args=args):
                done = self.run_ro_all(*args)
                self.assertEqual(done.returncode, 2)
                self.assertFalse(self.log.exists())

    def test_without_terminal_refuses_before_preparing_any_tool(self):
        done = self.run_ro_all(mock_terminal=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('requires terminal input', done.stderr)
        self.assertFalse(self.log.exists())

    def test_help_flag_prints_usage_and_exits_zero(self):
        done = self.run_ro_all('--help')
        self.assertEqual(done.returncode, 0)
        self.assertIn('Usage: ro-all.sh', done.stdout)
        self.assertFalse(self.log.exists())


if __name__ == '__main__':
    unittest.main()

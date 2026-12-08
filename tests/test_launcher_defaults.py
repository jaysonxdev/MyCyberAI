"""Offline guard for Start-MyCyberAI.ps1. Reads the script text only; never runs it.

Ordinary study must not enable Kali SSH. SSH is possible only through the explicit
-EnableKaliSsh switch, and the SSH key checks live only inside that opt-in block.
"""
import re
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'Start-MyCyberAI.ps1'


def _split(text):
    """Return (outside, optin_block) around the `if ($EnableKaliSsh) { ... }` block."""
    start = text.find('if ($EnableKaliSsh) {')
    if start < 0:
        return text, ''  # no opt-in block: every line counts as the default path
    depth, index = 0, text.index('{', start)
    for position in range(index, len(text)):
        if text[position] == '{':
            depth += 1
        elif text[position] == '}':
            depth -= 1
            if depth == 0:
                return text[:start] + text[position + 1:], text[index:position + 1]
    raise AssertionError('Unbalanced opt-in block')


class LauncherDefaultTests(unittest.TestCase):
    def setUp(self):
        self.text = SCRIPT.read_text(encoding='utf-8-sig')
        self.outside, self.optin = _split(self.text)

    def test_ssh_is_a_switch_that_defaults_off(self):
        self.assertRegex(self.text, r'\[switch\]\s*\$EnableKaliSsh')
        self.assertNotRegex(self.text, r'\$EnableKaliSsh\s*=\s*\$true')

    def test_default_path_sets_ssh_lab_and_live_teacher_off(self):
        for name in ('MYCYBERAI_KALI_SSH_ENABLED', 'MYCYBERAI_LAB_ENABLED', 'MYCYBERAI_LIVE_TEACHER_ENABLED'):
            self.assertRegex(self.outside, r"\$env:%s\s*=\s*'0'" % name)

    def test_nothing_outside_the_opt_in_enables_ssh_lab_or_live_teacher(self):
        enabled = re.findall(r"\$env:(MYCYBERAI_[A-Z_]*ENABLED)\s*=\s*'?1'?", self.outside)
        self.assertEqual(enabled, [])

    def test_ssh_can_only_be_enabled_inside_the_opt_in_block(self):
        enabled = re.findall(r"\$env:(MYCYBERAI_[A-Z_]*ENABLED)\s*=\s*'?1'?", self.optin)
        self.assertEqual(enabled, ['MYCYBERAI_KALI_SSH_ENABLED'])
        self.assertNotIn("SSH_ENABLED = '1'", self.outside)

    def test_ordinary_study_does_not_require_or_name_ssh_files(self):
        for token in ('KEY_FILE', 'KNOWN_HOSTS', 'HOST_FINGERPRINT', 'MYCYBERAI_KALI_USER', '.ssh', 'Test-Path -LiteralPath $dedicatedFile'):
            self.assertNotIn(token, self.outside)
            self.assertIn(token, self.optin)

    def test_only_the_venv_check_gates_ordinary_start(self):
        self.assertIn(".venv\\Scripts\\python.exe", self.outside)
        self.assertIn('scripts\\run_local.py', self.outside)
        self.assertEqual(len(re.findall(r'\bthrow\b', self.outside)), 1)

    def test_no_system_changing_commands(self):
        banned = ('netsh', 'NetFirewall', 'New-NetFirewallRule', 'Set-NetIPInterface', 'vmrun', 'vmware',
                  'Start-Process', 'Invoke-Expression', 'iex ', 'Set-ExecutionPolicy', 'ssh.exe',
                  'Add-Content', 'Set-Content', 'Remove-Item', 'reg add', 'Set-ItemProperty')
        lowered = self.text.lower()
        for word in banned:
            self.assertNotIn(word.lower(), lowered)

    def test_no_private_key_contents_are_read(self):
        for word in ('Get-Content', 'ReadAllText', 'ReadAllBytes', 'BEGIN OPENSSH', 'PRIVATE KEY'):
            self.assertNotIn(word, self.text)


if __name__ == '__main__':
    unittest.main()

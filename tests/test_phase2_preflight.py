"""Process coverage regressions without invoking VMware or host queries."""
from pathlib import Path
import re
import unittest


class PreflightProcessCoverage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = (Path(__file__).resolve().parents[1]/'scripts/phase2_boot_preflight.ps1').read_text()
        expressions = re.findall(r"\$_.Name -match '([^']+)'", source)
        if len(expressions) != 1:
            raise AssertionError('Process predicate ambiguous')
        cls.predicate = re.compile(expressions[0], re.IGNORECASE)

    def test_vmplayer_gui_is_not_a_false_negative(self):
        self.assertIsNotNone(self.predicate.fullmatch('vmplayer.exe'))
        self.assertIsNotNone(self.predicate.fullmatch('VMPLAYER.EXE'))

    def test_existing_execution_and_gui_coverage_preserved(self):
        for name in ('vmware.exe','vmware-vmx.exe','vmware-vmx-debug.exe','vmrest.exe'):
            with self.subTest(name=name): self.assertIsNotNone(self.predicate.fullmatch(name))

    def test_background_services_not_equated_with_running_vm(self):
        for name in ('vmware-authd.exe','vmware-tray.exe','vmware-usbarbitrator64.exe','vmnetdhcp.exe','not-vmplayer.exe','vmware.exe.bak'):
            with self.subTest(name=name): self.assertIsNone(self.predicate.fullmatch(name))

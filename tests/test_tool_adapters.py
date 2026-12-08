"""Unit tests for MyCyberAI Security Tool Adapters (Phase L0 Batch 1: Ghidra, capa, Volatility 3, YARA-X)."""
import unittest

from mycyberai.adapters.base import AdapterMode, ToolExecutionResult
from mycyberai.adapters.capa import CapaAdapter
from mycyberai.adapters.ghidra import GhidraAdapter
from mycyberai.adapters.registry import (
    audit_adapter_installations,
    get_adapter,
    list_supported_adapters,
)
from mycyberai.adapters.volatility3 import Volatility3Adapter
from mycyberai.adapters.yara_x import YaraXAdapter


class TestToolAdapters(unittest.TestCase):
    def test_registry_contains_all_batch1_tools(self):
        """Verifies that all 4 tools in Batch 1 are registered."""
        supported = list_supported_adapters()
        self.assertEqual(supported, ["capa", "ghidra", "volatility3", "yara_x"])

        for tid in supported:
            adapter = get_adapter(tid)
            self.assertIsNotNone(adapter)
            self.assertEqual(adapter.tool_id, tid)
            self.assertEqual(adapter.mode, AdapterMode.SIMULATION_ONLY)

    def test_ghidra_adapter_simulation_and_validation(self):
        """Verifies Ghidra headless analysis simulation, argument schemas, and path traversal guards."""
        adapter = GhidraAdapter()

        # 1. Valid command with fixture
        argv = ["analyzeHeadless", "my_proj", "proj1", "-import", "sample.bin", "-readOnly"]
        fixtures = ["sample.bin"]
        res = adapter.execute(argv, fixture_files=fixtures)
        self.assertEqual(res.exit_code, 0)
        self.assertTrue(res.simulated)
        self.assertIn("[SIMULATED OUTPUT - NOT EXECUTED]", res.stdout)
        self.assertIn("SIMULATED GHIDRA DECOMPILATION: main", res.stdout)
        self.assertIn("compute_value", res.stdout)

        # 2. Rejection of missing required project args
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["analyzeHeadless", "only_one_arg"])
        self.assertIn("requires project location and project name", str(ctx.exception))

        # 3. Rejection of unapproved flag
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["analyzeHeadless", "p", "n", "-badFlag", "foo"])
        self.assertIn("Disallowed Ghidra flag", str(ctx.exception))

        # 4. Path traversal rejection
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["analyzeHeadless", "p", "n", "-import", "../../evil.bin"])
        self.assertIn("Path traversal", str(ctx.exception))

        # 5. Non-fixture file rejection
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["analyzeHeadless", "p", "n", "-import", "unauthorized.bin"], fixture_files=["sample.bin"])
        self.assertIn("not an approved fixture", str(ctx.exception))

        # 6. Read-only install check
        status = adapter.check_installed()
        self.assertEqual(status["tool_id"], "ghidra")
        self.assertIn("missing_dependencies", status)
        self.assertEqual(status["readiness"], "SIMULATION_READY")

    def test_capa_adapter_simulation_and_validation(self):
        """Verifies capa capability detection simulation and schema enforcement."""
        adapter = CapaAdapter()

        # 1. Valid command
        argv = ["capa", "-v", "sample.bin"]
        fixtures = ["sample.bin"]
        res = adapter.execute(argv, fixture_files=fixtures)
        self.assertEqual(res.exit_code, 0)
        self.assertTrue(res.simulated)
        self.assertIn("[SIMULATED OUTPUT - NOT EXECUTED]", res.stdout)
        self.assertIn("ATT&CK Tactic", res.stdout)
        self.assertIn("DEFENSE EVASION", res.stdout)

        # 2. Disallowed flag rejection
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["capa", "--download-rules", "sample.bin"])
        self.assertIn("Disallowed capa flag", str(ctx.exception))

        # 3. Path traversal rejection
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["capa", "../../../etc/passwd"])
        self.assertIn("Path traversal", str(ctx.exception))

        # 4. Non-fixture file rejection
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["capa", "unapproved.exe"], fixture_files=["sample.bin"])
        self.assertIn("not an approved fixture", str(ctx.exception))

        # 5. Check installed
        status = adapter.check_installed()
        self.assertEqual(status["tool_id"], "capa")
        self.assertEqual(status["readiness"], "SIMULATION_READY")

    def test_volatility3_adapter_simulation_and_validation(self):
        """Verifies Volatility 3 memory forensics simulation and plugin allowlisting."""
        adapter = Volatility3Adapter()

        # 1. Valid windows.info command
        argv = ["vol", "-f", "mem.raw", "windows.info"]
        fixtures = ["mem.raw"]
        res = adapter.execute(argv, fixture_files=fixtures)
        self.assertEqual(res.exit_code, 0)
        self.assertTrue(res.simulated)
        self.assertIn("[SIMULATED OUTPUT - NOT EXECUTED]", res.stdout)
        self.assertIn("Kernel Base", res.stdout)

        # 2. Valid windows.pslist command
        argv_ps = ["vol", "-f", "mem.raw", "windows.pslist"]
        res_ps = adapter.execute(argv_ps, fixture_files=fixtures)
        self.assertIn("ImageFileName", res_ps.stdout)
        self.assertIn("lsass.exe", res_ps.stdout)

        # 3. Disallowed plugin rejection
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["vol", "-f", "mem.raw", "malicious_unapproved_plugin"])
        self.assertIn("not in approved allowlist", str(ctx.exception))

        # 4. Missing -f argument rejection
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["vol", "windows.info"])
        self.assertIn("requires a memory dump file", str(ctx.exception))

        # 5. Path traversal rejection
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["vol", "-f", "../../../mem.raw", "windows.info"])
        self.assertIn("Path traversal", str(ctx.exception))

        # 6. Check installed
        status = adapter.check_installed()
        self.assertEqual(status["tool_id"], "volatility3")
        self.assertEqual(status["readiness"], "SIMULATION_READY")

    def test_yara_x_adapter_simulation_and_validation(self):
        """Verifies YARA-X Rust pattern matching simulation and command validation."""
        adapter = YaraXAdapter()

        # 1. Valid scan command
        argv = ["yr", "scan", "-s", "rules.yar", "sample.bin"]
        fixtures = ["rules.yar", "sample.bin"]
        res = adapter.execute(argv, fixture_files=fixtures)
        self.assertEqual(res.exit_code, 0)
        self.assertTrue(res.simulated)
        self.assertIn("[SIMULATED OUTPUT - NOT EXECUTED]", res.stdout)
        self.assertIn("SUSP_ELF_Packed", res.stdout)
        self.assertIn("SUSP_Embedded_IP", res.stdout)

        # 2. Invalid subcommand rejection
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["yr", "exploit", "rules.yar", "sample.bin"])
        self.assertIn("Unsupported YARA-X subcommand", str(ctx.exception))

        # 3. Missing arguments rejection
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["yr", "scan", "only_rules.yar"])
        self.assertIn("requires <rules_file> and <target>", str(ctx.exception))

        # 4. Path traversal rejection
        with self.assertRaises(ValueError) as ctx:
            adapter.validate_command(["yr", "scan", "rules.yar", "../../target.bin"])
        self.assertIn("Path traversal", str(ctx.exception))

        # 5. Check installed
        status = adapter.check_installed()
        self.assertEqual(status["tool_id"], "yara_x")
        self.assertEqual(status["readiness"], "SIMULATION_READY")

    def test_read_only_audit_all_installations(self):
        """Verifies that audit_adapter_installations returns non-destructive status for all adapters."""
        audit = audit_adapter_installations()
        self.assertEqual(len(audit), 4)
        for tid in ["ghidra", "capa", "volatility3", "yara_x"]:
            self.assertIn(tid, audit)
            self.assertIn("installed", audit[tid])
            self.assertIn("readiness", audit[tid])
            self.assertEqual(audit[tid]["readiness"], "SIMULATION_READY")


if __name__ == "__main__":
    unittest.main()

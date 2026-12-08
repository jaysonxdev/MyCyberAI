"""Unit and functional tests for Worker Supervisor and Tool Catalog."""

import os
import sys
import unittest

from mycyberai.workers.catalog import ToolCatalog, ToolSpec, get_default_catalog
from mycyberai.workers.cgroups import CgroupV2Manager
from mycyberai.workers.supervisor import (
    WorkerResult,
    WorkerStatus,
    WorkerSupervisor,
    WorkerTask,
)


class TestToolCatalog(unittest.TestCase):
    def setUp(self):
        self.catalog = ToolCatalog(allow_synthetic_tools=True)

    def test_registered_tools(self):
        self.assertIsNotNone(self.catalog.get_tool("nmap"))
        self.assertIsNotNone(self.catalog.get_tool("nikto"))
        self.assertIsNotNone(self.catalog.get_tool("python"))

    def test_unknown_tool(self):
        self.assertIsNone(self.catalog.get_tool("malicious_unregistered_binary"))

    def test_shell_metacharacter_rejection(self):
        tool = self.catalog.get_tool("python")
        self.assertIsNotNone(tool)

        dangerous_args_list = [
            ["-c", "print(1); rm -rf /"],
            ["-c", "print(1) | sh"],
            ["-c", "print(`whoami`)"],
            ["-c", "echo $VAR"],
            ["-c", "print(1) > /tmp/out"],
            ["-c", "print(1) < /etc/passwd"],
            ["-c", "print(1)\nprint(2)"],
            ["-c", "print(1)\x00print(2)"],
        ]

        for bad_args in dangerous_args_list:
            with self.subTest(bad_args=bad_args):
                with self.assertRaises(ValueError):
                    self.catalog.validate_arguments(tool, bad_args)


class TestWorkerSupervisor(unittest.TestCase):
    def setUp(self):
        self.catalog = ToolCatalog(allow_synthetic_tools=True)
        # Point to current python executable for synthetic testing
        current_py = sys.executable
        self.catalog.register_tool(
            ToolSpec(
                name="py_test",
                description="Test python runner",
                executable_names=(current_py,),
                default_timeout_seconds=10.0,
                max_timeout_seconds=30.0,
                is_synthetic_test_tool=True,
            )
        )
        self.supervisor = WorkerSupervisor(catalog=self.catalog, allow_network=False)

    def test_reject_unregistered_tool(self):
        task = WorkerTask(tool_name="unregistered_tool", args=["--help"])
        result = self.supervisor.run_task(task)
        self.assertEqual(result.status, WorkerStatus.REJECTED)
        self.assertIn("not in approved tool catalog", result.error_message)

    def test_reject_network_tool_when_network_disabled(self):
        # nmap requires network
        task = WorkerTask(tool_name="nmap", args=["-sV", "127.0.0.1"])
        result = self.supervisor.run_task(task)
        self.assertEqual(result.status, WorkerStatus.REJECTED)
        self.assertIn("network isolation is active", result.error_message)

    def test_reject_shell_metacharacters(self):
        task = WorkerTask(tool_name="py_test", args=["-c", "import sys; print(1)"])
        # Should succeed validation (no shell injection chars)
        # But if argument contains pipe or semicolon, must reject:
        bad_task = WorkerTask(tool_name="py_test", args=["-c", "import sys; sys.exit(0)"])
        result = self.supervisor.run_task(bad_task)
        self.assertEqual(result.status, WorkerStatus.REJECTED)
        self.assertIn("Argument validation failed", result.error_message)

    def test_successful_execution(self):
        task = WorkerTask(
            tool_name="py_test",
            args=["-c", "import sys\nsys.stdout.write('WORKER_SUCCESS')".replace("\n", " ") if False else "-c", "print('WORKER_SUCCESS')"],
        )
        # Use clean args without semicolon:
        clean_task = WorkerTask(
            tool_name="py_test",
            args=["-c", "print('WORKER_SUCCESS')"],
        )
        result = self.supervisor.run_task(clean_task)
        self.assertEqual(result.status, WorkerStatus.COMPLETED)
        self.assertEqual(result.exit_code, 0)
        self.assertIn("WORKER_SUCCESS", result.stdout)

    def test_process_failure_exit_code(self):
        task = WorkerTask(
            tool_name="py_test",
            args=["-c", "raise SystemExit(42)"],
        )
        result = self.supervisor.run_task(task)
        self.assertEqual(result.status, WorkerStatus.FAILED)
        self.assertEqual(result.exit_code, 42)

    def test_timeout_enforcement(self):
        task = WorkerTask(
            tool_name="py_test",
            args=["-c", "import time\ntime.sleep(10)".replace("\n", " ") if False else "-c", "import time; time.sleep(10)"],
            timeout_seconds=0.5,
        )
        # Note: "import time; time.sleep(10)" has semicolon which is rejected by catalog.
        # We can pass an external script or use python argument syntax without semicolon:
        script_args = ["-c", "import time, sys\ntime.sleep(10)".replace("\n", " ") if False else "-c", "import time\ntime.sleep(10)"]
        # To avoid semicolon and newline, python can use multiple -c or an expression:
        # e.g., ["-c", "[__import__('time').sleep(10)]"]
        no_semi_task = WorkerTask(
            tool_name="py_test",
            args=["-c", "[__import__('time').sleep(10)]"],
            timeout_seconds=0.5,
        )
        result = self.supervisor.run_task(no_semi_task)
        self.assertEqual(result.status, WorkerStatus.TIMEOUT)
        self.assertIsNone(result.exit_code)
        self.assertIn("exceeded timeout limit", result.error_message)


if __name__ == "__main__":
    unittest.main()

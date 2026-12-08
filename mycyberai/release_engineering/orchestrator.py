"""Deterministic Offline Test Orchestration Framework.

Coordinates execution across:
- Python test discovery and suite execution.
- Dart unit and service tests.
- Cross-phase compatibility test suites (Phases 8-15).
- Security boundary test runners.
- Frozen teaching QA contracts.

Captures command, environment, commit hash, duration, exit code, and comprehensive
breakdowns of passed, failed, and skipped tests without omissions.
"""

import os
import subprocess
import time
import platform
import datetime
import re
from typing import List, Dict, Optional, Any
from .models import TestRunResult


class TestOrchestrator:
    """Manages multi-lingual deterministic test orchestration."""

    def __init__(self, repo_root: Optional[str] = None):
        self.repo_root = repo_root or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.run_history: List[TestRunResult] = []

    def get_current_commit_hash(self) -> str:
        """Retrieve current git commit hash."""
        try:
            res = subprocess.run(
                ["git", "-C", self.repo_root, "rev-parse", "HEAD"],
                capture_output=True, text=True, check=True
            )
            return res.stdout.strip()
        except Exception:
            return "UNKNOWN_COMMIT"

    def record_run(
        self,
        suite_name: str,
        runner_type: str,
        command: str,
        duration: float,
        exit_code: int,
        total: int,
        passed: int,
        failed: int,
        skipped: int,
        skipped_names: Optional[List[str]] = None,
        failure_details: Optional[List[str]] = None
    ) -> TestRunResult:
        """Create and store test run result receipt."""
        if any(type(n) is not int or n < 0 for n in [exit_code,total,passed,failed,skipped]) or passed+failed+skipped != total:
            raise ValueError("Inconsistent reported test counts")
        result = TestRunResult(
            suite_name=suite_name,
            runner_type=runner_type,
            command=command,
            commit_hash="UNVERIFIED_SELF_REPORT_NO_TESTED_REVISION",
            duration_seconds=round(duration, 3),
            environment=platform.platform(),
            verification_status="UNVERIFIED_SELF_REPORT",
            execution_kind="REPORTED_NOT_OBSERVED",
            exit_code=exit_code,
            total_tests=total,
            passed_tests=passed,
            failed_tests=failed,
            skipped_tests=skipped,
            skipped_test_names=skipped_names or [],
            failure_details=failure_details or []
        )
        self.run_history.append(result)
        return result

    def parse_python_unittest_output(self, output: str) -> Dict[str, Any]:
        """Parse Python unittest discovery output string."""
        total = 0
        skipped = 0
        failed = 0
        passed = 0
        skipped_names = []

        # Parse 'Ran X tests in Ys'
        ran_match = re.search(r"Ran (\d+) tests? in", output)
        if ran_match:
            total = int(ran_match.group(1))

        # Parse skipped count
        skip_match = re.search(r"skipped=(\d+)", output)
        if skip_match:
            skipped = int(skip_match.group(1))

        # Parse failures and errors
        fail_match = re.search(r"FAILED \((?:failures=(\d+))?(?:, )?(?:errors=(\d+))?", output)
        if fail_match:
            f1 = int(fail_match.group(1) or 0)
            f2 = int(fail_match.group(2) or 0)
            failed = f1 + f2

        passed = max(0, total - failed - skipped)

        # Extract skipped test names if logged
        for line in output.splitlines():
            if "skipped '" in line or "Skipped:" in line:
                skipped_names.append(line.strip())

        return {
            "total": total,
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "skipped_names": skipped_names
        }

    def parse_dart_test_output(self, output: str) -> Dict[str, Any]:
        """Parse Dart test output string."""
        passed = 0
        failed = 0
        total = 0

        # Pattern: 'All tests passed!' or '00:00 +X: All tests passed!'
        pass_match = re.search(r"\+(\d+): All tests passed!", output)
        if pass_match:
            passed = int(pass_match.group(1))
            total = passed
        else:
            # Fallback pattern
            passed_items = len(re.findall(r"\+\d+: ", output))
            failed_items = len(re.findall(r"\-\d+: ", output))
            passed = passed_items
            failed = failed_items
            total = passed + failed

        return {
            "total": total,
            "passed": passed,
            "failed": failed,
            "skipped": 0,
            "skipped_names": []
        }

    def run_compatibility_suite(self, python_bin):
        raise PermissionError("Release API never launches processes. Use the explicit offline QA CLI and retain its receipts.")

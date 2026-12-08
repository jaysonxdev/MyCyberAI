"""Unit and integration tests for the Autonomous Research Coordinator (Milestone H4)."""
import tempfile
import unittest
from pathlib import Path

from mycyberai.research_coordinator import (
    ResearchCoordinator,
    STATUS_CANCELLED,
    STATUS_COMPLETED,
    STATUS_PENDING,
)
from mycyberai.telegram.queue import TelegramOutboundQueue


class TestResearchCoordinator(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "test_research.sqlite3")
        self.clock_val = 2000.0
        self.queue = TelegramOutboundQueue(self.db_path, clock=lambda: self.clock_val)
        self.coordinator = ResearchCoordinator(
            db_path=self.db_path,
            telegram_queue=self.queue,
            telegram_chat_id=12345,
            clock=lambda: self.clock_val,
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_create_and_deduplicate_task(self):
        t1 = self.coordinator.create_task(
            topic="Firmware Security",
            objective="Analyze firmware header verification defects",
            schedule_type="one_time",
        )
        self.assertEqual(t1.status, STATUS_PENDING)

        # Duplicate task with same topic & objective should return existing task
        t2 = self.coordinator.create_task(
            topic="firmware security ",
            objective="analyze firmware header verification defects",
            schedule_type="one_time",
        )
        self.assertEqual(t1.task_id, t2.task_id)

    def test_offline_execution_and_findings_generation(self):
        task = self.coordinator.create_task(
            topic="ELF Binary Underflow",
            objective="Investigate Section Header Table underflows in ELF loaders",
            schedule_type="one_time",
        )

        results = self.coordinator.execute_due_tasks()
        self.assertEqual(len(results), 1)
        res = results[0]
        self.assertEqual(res["task_id"], task.task_id)
        self.assertGreaterEqual(res["findings_count"], 1)

        # Check task updated to COMPLETED
        updated_task = self.coordinator.get_task(task.task_id)
        self.assertEqual(updated_task.status, STATUS_COMPLETED)
        self.assertEqual(updated_task.run_count, 1)

        # Check findings stored in database
        findings = self.coordinator.get_findings_for_task(task.task_id)
        self.assertGreaterEqual(len(findings), 1)
        self.assertIn("CVE-2026-1102", [f["cve_id"] for f in findings])

        # Check Telegram alert was enqueued
        item = self.queue.claim_next()
        self.assertIsNotNone(item)
        self.assertIn("Autonomous research completed", item["text"])
        self.assertIn("ELF", item["text"])

    def test_recurring_task_rescheduling(self):
        task = self.coordinator.create_task(
            topic="Network Protocols",
            objective="Analyze TCP termination anomalies",
            schedule_type="recurring",
            interval_seconds=300.0,
            max_runs=2,
        )

        # 1st run
        self.coordinator.execute_due_tasks()
        t_after_1 = self.coordinator.get_task(task.task_id)
        self.assertEqual(t_after_1.run_count, 1)
        self.assertEqual(t_after_1.status, STATUS_PENDING)
        self.assertEqual(t_after_1.next_run_at, 2300.0)

        # No tasks due at clock 2000
        self.assertEqual(len(self.coordinator.execute_due_tasks()), 0)

        # Advance clock to 2301
        self.clock_val = 2301.0
        self.coordinator.execute_due_tasks()
        t_after_2 = self.coordinator.get_task(task.task_id)
        self.assertEqual(t_after_2.run_count, 2)
        # Reached max_runs -> COMPLETED
        self.assertEqual(t_after_2.status, STATUS_COMPLETED)

    def test_cancellation_and_emergency_stop(self):
        task = self.coordinator.create_task(
            topic="File Permissions",
            objective="Monitor temp directory umasks",
            schedule_type="one_time",
        )
        self.coordinator.set_emergency_stop(True)
        self.assertTrue(self.coordinator.is_emergency_stop_engaged)

        cancelled = self.coordinator.get_task(task.task_id)
        self.assertEqual(cancelled.status, STATUS_CANCELLED)

        # Cannot execute while emergency stop active
        self.assertEqual(len(self.coordinator.execute_due_tasks()), 0)

        # Cannot create new tasks
        with self.assertRaises(RuntimeError):
            self.coordinator.create_task("Topic", "Objective")


if __name__ == "__main__":
    unittest.main()

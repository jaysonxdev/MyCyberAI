"""Autonomous Research Coordinator: Offline task scheduling, synthetic advisory processing, and notification integration."""
import hashlib
import json
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from typing import Any, Callable
from uuid import uuid4

# Task states
STATUS_PENDING = "PENDING"
STATUS_RUNNING = "RUNNING"
STATUS_COMPLETED = "COMPLETED"
STATUS_FAILED = "FAILED"
STATUS_CANCELLED = "CANCELLED"

# Synthetic offline CVE research catalog (zero network access required)
SYNTHETIC_RESEARCH_FIXTURES = [
    {
        "cve_id": "CVE-2026-1101",
        "topic": "firmware",
        "title": "Toy Firmware Header Length Verification Defect",
        "summary": "Firmware image parser lacks validation on header magic and chunk sizes, enabling out-of-bounds reads in mock bootloaders.",
        "defensive_guidance": "Implement cryptographic signature checks (Ed25519/HMAC) and bounds verification before payload handoff.",
        "keywords": ("firmware", "header", "bootloader", "crypto", "signature"),
    },
    {
        "cve_id": "CVE-2026-1102",
        "topic": "binary",
        "title": "ELF Section Header Table Parsing Underflow",
        "summary": "Improper calculation of e_shnum in 32-bit ELF loaders leads to memory corruption when parsing malformed section tables.",
        "defensive_guidance": "Enforce strict size checks and isolate parser execution within sandboxed memory spaces.",
        "keywords": ("elf", "binary", "loader", "section", "readelf"),
    },
    {
        "cve_id": "CVE-2026-1103",
        "topic": "permissions",
        "title": "Insecure Temporary File Permissions in Local Daemons",
        "summary": "Local services create diagnostic logs with world-writable permissions (0666), permitting symlink injection.",
        "defensive_guidance": "Use mkstemp() with 0600 umask and avoid predictable file paths in shared directories.",
        "keywords": ("permissions", "chmod", "file", "linux", "umask"),
    },
    {
        "cve_id": "CVE-2026-1104",
        "topic": "network",
        "title": "Unauthenticated TCP Session Termination in Synthetic Protocol",
        "summary": "Simulated transport engine accepts RST packets without sequence number validation.",
        "defensive_guidance": "Verify TCP sequence numbers against window boundaries before accepting teardown packets.",
        "keywords": ("network", "protocol", "tcp", "handshake", "packet"),
    },
    {
        "cve_id": "CVE-2026-1105",
        "topic": "input",
        "title": "Integer Overflow in Buffer Allocation Logic",
        "summary": "Arithmetic overflow in size calculation allocates undersized buffer for incoming payload.",
        "defensive_guidance": "Validate upper bounds before arithmetic operations; reject inputs exceeding INT_MAX - overhead.",
        "keywords": ("input", "buffer", "overflow", "integer", "remediation"),
    },
]


@dataclass(frozen=True)
class ResearchTask:
    task_id: str
    schedule_type: str
    interval_seconds: float | None
    topic: str
    objective: str
    status: str
    priority: int
    fingerprint: str
    budget_tokens: int
    budget_seconds: float
    created_at: float
    next_run_at: float
    last_run_at: float | None
    run_count: int
    max_runs: int
    findings_count: int
    last_finding_summary: str | None
    last_error: str | None


class ResearchCoordinator:
    """Schedules, coordinates, and executes autonomous offline cybersecurity research."""

    def __init__(
        self,
        db_path: str,
        telegram_queue=None,
        telegram_chat_id: int | None = None,
        clock: Callable[[], float] = time.time,
    ):
        self.db_path = db_path
        self.telegram_queue = telegram_queue
        self.telegram_chat_id = telegram_chat_id
        self.clock = clock
        self._emergency_stop = False
        self.initialize()

    @contextmanager
    def _connect(self):
        with closing(sqlite3.connect(self.db_path, timeout=10.0)) as conn, conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn

    def initialize(self):
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS research_tasks (
                    task_id TEXT PRIMARY KEY,
                    schedule_type TEXT NOT NULL CHECK(schedule_type IN ('one_time', 'recurring')),
                    interval_seconds REAL,
                    topic TEXT NOT NULL,
                    objective TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING'
                        CHECK(status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED')),
                    priority INTEGER NOT NULL DEFAULT 2,
                    fingerprint TEXT UNIQUE NOT NULL,
                    budget_tokens INTEGER DEFAULT 4096,
                    budget_seconds REAL DEFAULT 300.0,
                    created_at REAL NOT NULL,
                    next_run_at REAL NOT NULL,
                    last_run_at REAL,
                    run_count INTEGER NOT NULL DEFAULT 0,
                    max_runs INTEGER DEFAULT 1,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    last_finding_summary TEXT,
                    last_error TEXT
                );
                CREATE TABLE IF NOT EXISTS research_findings (
                    finding_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL REFERENCES research_tasks(task_id),
                    source TEXT NOT NULL,
                    cve_id TEXT,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    defensive_guidance TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_research_tasks_due 
                    ON research_tasks (status, next_run_at);
            """)
            conn.commit()

    def set_emergency_stop(self, stop: bool = True):
        """Engage emergency stop latch; blocks all tasks and cancels active runs."""
        self._emergency_stop = stop
        if stop:
            self.cancel_all_pending("Emergency stop engaged")

    @property
    def is_emergency_stop_engaged(self) -> bool:
        return self._emergency_stop

    @staticmethod
    def compute_fingerprint(topic: str, objective: str) -> str:
        key = f"{topic.strip().lower()}:{objective.strip().lower()}"
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    def create_task(
        self,
        topic: str,
        objective: str,
        schedule_type: str = "one_time",
        interval_seconds: float | None = None,
        max_runs: int = 1,
        priority: int = 2,
        delay_seconds: float = 0.0,
    ) -> ResearchTask:
        """Create a new research task or return existing if duplicate."""
        if self._emergency_stop:
            raise RuntimeError("Cannot create research task: Emergency stop engaged")

        fp = self.compute_fingerprint(topic, objective)
        now = self.clock()
        next_run = now + delay_seconds

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM research_tasks WHERE fingerprint = ?",
                (fp,),
            ).fetchone()

            if existing:
                # If already pending or running, reuse existing task
                if existing["status"] in (STATUS_PENDING, STATUS_RUNNING):
                    return self._row_to_task(existing)
                # If completed or cancelled, reset it to pending
                conn.execute(
                    """
                    UPDATE research_tasks
                    SET status = 'PENDING', next_run_at = ?, last_error = NULL
                    WHERE fingerprint = ?
                    """,
                    (next_run, fp),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM research_tasks WHERE fingerprint = ?", (fp,)).fetchone()
                return self._row_to_task(row)

            task_id = str(uuid4())
            conn.execute(
                """
                INSERT INTO research_tasks (
                    task_id, schedule_type, interval_seconds, topic,
                    objective, status, priority, fingerprint, created_at,
                    next_run_at, max_runs
                ) VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?, ?)
                """,
                (
                    task_id,
                    schedule_type,
                    interval_seconds,
                    topic.strip(),
                    objective.strip(),
                    priority,
                    fp,
                    now,
                    next_run,
                    max_runs,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM research_tasks WHERE task_id = ?", (task_id,)).fetchone()
            return self._row_to_task(row)

    def get_task(self, task_id: str) -> ResearchTask | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM research_tasks WHERE task_id = ?", (task_id,)).fetchone()
            return self._row_to_task(row) if row else None

    def get_findings_for_task(self, task_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM research_findings WHERE task_id = ? ORDER BY created_at DESC",
                (task_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def _row_to_task(self, row: sqlite3.Row) -> ResearchTask:
        d = dict(row)
        return ResearchTask(
            task_id=d["task_id"],
            schedule_type=d["schedule_type"],
            interval_seconds=d["interval_seconds"],
            topic=d["topic"],
            objective=d["objective"],
            status=d["status"],
            priority=d["priority"],
            fingerprint=d["fingerprint"],
            budget_tokens=d["budget_tokens"],
            budget_seconds=d["budget_seconds"],
            created_at=d["created_at"],
            next_run_at=d["next_run_at"],
            last_run_at=d["last_run_at"],
            run_count=d["run_count"],
            max_runs=d["max_runs"],
            findings_count=d["findings_count"],
            last_finding_summary=d["last_finding_summary"],
            last_error=d["last_error"],
        )

    def execute_due_tasks(self, max_tasks: int = 5) -> list[dict[str, Any]]:
        """Find and execute eligible research tasks offline."""
        if self._emergency_stop:
            return []

        now = self.clock()
        results: list[dict[str, Any]] = []

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM research_tasks
                WHERE status = 'PENDING' AND next_run_at <= ?
                ORDER BY priority ASC, next_run_at ASC
                LIMIT ?
                """,
                (now, max_tasks),
            ).fetchall()

        for r in rows:
            task = self._row_to_task(r)
            res = self._run_single_task(task)
            results.append(res)

        return results

    def _run_single_task(self, task: ResearchTask) -> dict[str, Any]:
        """Execute task against offline synthetic advisory fixtures."""
        now = self.clock()

        # Mark RUNNING
        with self._connect() as conn:
            conn.execute(
                "UPDATE research_tasks SET status = 'RUNNING', last_run_at = ? WHERE task_id = ?",
                (now, task.task_id),
            )
            conn.commit()

        # Analyze topic against synthetic offline CVE fixtures
        query_terms = set(task.topic.casefold().split() + task.objective.casefold().split())
        matched_fixtures = []

        for fix in SYNTHETIC_RESEARCH_FIXTURES:
            score = 0
            for term in query_terms:
                if len(term) < 3:
                    continue
                if any(term in kw for kw in fix["keywords"]):
                    score += 2
                if term in fix["summary"].casefold() or term in fix["title"].casefold():
                    score += 1
            if score > 0 or task.topic.casefold() in fix["topic"].casefold():
                matched_fixtures.append(fix)

        # Fallback to first fixture if broad topic requested
        if not matched_fixtures and SYNTHETIC_RESEARCH_FIXTURES:
            matched_fixtures = [SYNTHETIC_RESEARCH_FIXTURES[0]]

        # Record findings
        findings_created = []
        with self._connect() as conn:
            for fix in matched_fixtures:
                fid = str(uuid4())
                conn.execute(
                    """
                    INSERT INTO research_findings (
                        finding_id, task_id, source, cve_id, title,
                        summary, defensive_guidance, created_at
                    ) VALUES (?, ?, 'offline_synthetic_fixture', ?, ?, ?, ?, ?)
                    """,
                    (
                        fid,
                        task.task_id,
                        fix["cve_id"],
                        fix["title"],
                        fix["summary"],
                        fix["defensive_guidance"],
                        now,
                    ),
                )
                findings_created.append(fix)

            new_run_count = task.run_count + 1
            new_findings_count = task.findings_count + len(findings_created)
            last_summary = findings_created[0]["title"] if findings_created else "No findings"

            # Determine next status and schedule
            if task.schedule_type == "recurring" and (task.max_runs <= 0 or new_run_count < task.max_runs):
                interval = task.interval_seconds or 3600.0
                next_run = now + interval
                conn.execute(
                    """
                    UPDATE research_tasks
                    SET status = 'PENDING', run_count = ?, next_run_at = ?,
                        findings_count = ?, last_finding_summary = ?
                    WHERE task_id = ?
                    """,
                    (new_run_count, next_run, new_findings_count, last_summary, task.task_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE research_tasks
                    SET status = 'COMPLETED', run_count = ?,
                        findings_count = ?, last_finding_summary = ?
                    WHERE task_id = ?
                    """,
                    (new_run_count, new_findings_count, last_summary, task.task_id),
                )
            conn.commit()

        # Send Telegram notification if queue configured
        if self.telegram_queue and self.telegram_chat_id:
            from .telegram.formatting import format_alert_card
            from .telegram.queue import P2_ALERT

            cve_str = f" ({findings_created[0]['cve_id']})" if findings_created[0].get("cve_id") else ""
            summary_text = (
                f"Autonomous research completed for topic: {task.topic}\n"
                f"Findings identified: {len(findings_created)}\n"
                f"Primary Finding: {findings_created[0]['title']}{cve_str}\n\n"
                f"Guidance: {findings_created[0]['defensive_guidance']}"
            )
            card = format_alert_card(
                priority="P2",
                title=f"Research Round: {task.topic}",
                body=summary_text,
                source="Autonomous Research Coordinator",
            )
            self.telegram_queue.enqueue(
                priority=P2_ALERT,
                chat_id=self.telegram_chat_id,
                text=card,
                dedup_key=f"research_alert:{task.task_id}:{new_run_count}",
            )

        return {
            "task_id": task.task_id,
            "status": "COMPLETED",
            "findings_count": len(findings_created),
            "findings": findings_created,
        }

    def cancel_task(self, task_id: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE research_tasks SET status = 'CANCELLED' WHERE task_id = ? AND status IN ('PENDING', 'RUNNING')",
                (task_id,),
            )
            conn.commit()
            return cursor.rowcount > 0

    def cancel_all_pending(self, reason: str = "Admin cancellation") -> int:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE research_tasks
                SET status = 'CANCELLED', last_error = ?
                WHERE status IN ('PENDING', 'RUNNING')
                """,
                (reason,),
            )
            conn.commit()
            return cursor.rowcount

"""Persistent SQLite outbound notification queue with prioritization, deduplication, and retry backoff."""
import json
import sqlite3
import time
from contextlib import closing, contextmanager
from uuid import uuid4
from .formatting import split_telegram_message

# Priority tiers: Lower integer = higher priority
P0_TRIPWIRE = 0   # Emergency stop, security tripwire, audit compromise
P1_APPROVAL = 1   # Interactive supervisor demonstration approval cards
P2_ALERT = 2      # Research findings, CVE alerts, batch job completions
P3_SUMMARY = 3    # Daily curriculum summaries, routine study reminders


class TelegramOutboundQueue:
    """Durable priority queue backed by SQLite for outbound Telegram messages."""

    def __init__(
        self,
        db_path: str,
        backoff_base_seconds: float = 1.0,
        backoff_max_seconds: float = 60.0,
        clock=time.time,
    ):
        self.db_path = db_path
        self.backoff_base = backoff_base_seconds
        self.backoff_max = backoff_max_seconds
        self.clock = clock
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
                CREATE TABLE IF NOT EXISTS telegram_outbound_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    queue_id TEXT UNIQUE NOT NULL,
                    priority INTEGER NOT NULL,
                    chat_id INTEGER NOT NULL,
                    text TEXT NOT NULL,
                    parse_mode TEXT DEFAULT 'MarkdownV2',
                    reply_markup TEXT,
                    dedup_key TEXT,
                    status TEXT NOT NULL DEFAULT 'QUEUED',
                    retry_count INTEGER NOT NULL DEFAULT 0,
                    max_retries INTEGER NOT NULL DEFAULT 5,
                    next_attempt_at REAL NOT NULL,
                    created_at REAL NOT NULL,
                    sent_at REAL,
                    error_message TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_tg_queue_claim 
                    ON telegram_outbound_queue (status, next_attempt_at, priority);
                CREATE INDEX IF NOT EXISTS idx_tg_queue_dedup 
                    ON telegram_outbound_queue (dedup_key) WHERE dedup_key IS NOT NULL;
            """)
            conn.commit()

    def enqueue(
        self,
        priority: int,
        chat_id: int,
        text: str,
        parse_mode: str = "MarkdownV2",
        reply_markup: dict | None = None,
        dedup_key: str | None = None,
        max_retries: int = 5,
    ) -> list[str]:
        """Enqueue message(s). If text > 4096, it is split into ordered chunks."""
        now = self.clock()
        chunks = split_telegram_message(text, max_length=4096)
        markup_json = json.dumps(reply_markup) if reply_markup else None
        queue_ids: list[str] = []

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            # Check deduplication key if provided
            if dedup_key:
                existing = conn.execute(
                    """
                    SELECT queue_id FROM telegram_outbound_queue
                    WHERE dedup_key = ? AND status IN ('QUEUED', 'DELIVERING')
                    LIMIT 1
                    """,
                    (dedup_key,),
                ).fetchone()
                if existing:
                    # Already queued; suppress duplicate
                    return [existing["queue_id"]]

            for idx, chunk in enumerate(chunks):
                qid = str(uuid4())
                chunk_dedup = f"{dedup_key}:{idx}" if dedup_key and len(chunks) > 1 else dedup_key
                # Put markup only on the last chunk
                chunk_markup = markup_json if idx == len(chunks) - 1 else None
                conn.execute(
                    """
                    INSERT INTO telegram_outbound_queue (
                        queue_id, priority, chat_id, text, parse_mode,
                        reply_markup, dedup_key, status, retry_count,
                        max_retries, next_attempt_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'QUEUED', 0, ?, ?, ?)
                    """,
                    (
                        qid,
                        priority,
                        chat_id,
                        chunk,
                        parse_mode,
                        chunk_markup,
                        chunk_dedup,
                        max_retries,
                        now + (idx * 0.01),  # slight offset preserves ordering
                        now + (idx * 0.01),
                    ),
                )
                queue_ids.append(qid)
            conn.commit()

        return queue_ids

    def claim_next(self, now: float | None = None) -> dict | None:
        """Atomically claim the next eligible message for delivery."""
        current_time = now if now is not None else self.clock()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT * FROM telegram_outbound_queue
                WHERE status = 'QUEUED' AND next_attempt_at <= ?
                ORDER BY priority ASC, next_attempt_at ASC, id ASC
                LIMIT 1
                """,
                (current_time,),
            ).fetchone()

            if not row:
                return None

            conn.execute(
                "UPDATE telegram_outbound_queue SET status = 'DELIVERING' WHERE id = ?",
                (row["id"],),
            )
            conn.commit()

            item = dict(row)
            item["status"] = "DELIVERING"
            if item["reply_markup"]:
                item["reply_markup"] = json.loads(item["reply_markup"])
            return item

    def mark_delivered(self, queue_id: str):
        """Mark item as successfully sent."""
        now = self.clock()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE telegram_outbound_queue
                SET status = 'DELIVERED', sent_at = ?
                WHERE queue_id = ?
                """,
                (now, queue_id),
            )
            conn.commit()

    def mark_failed(self, queue_id: str, error: str, retryable: bool = True):
        """Record delivery failure and schedule retry or mark permanently failed."""
        now = self.clock()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT retry_count, max_retries FROM telegram_outbound_queue WHERE queue_id = ?",
                (queue_id,),
            ).fetchone()

            if not row:
                return

            new_count = row["retry_count"] + 1
            if retryable and new_count < row["max_retries"]:
                delay = min(self.backoff_max, self.backoff_base * (2 ** (new_count - 1)))
                next_time = now + delay
                conn.execute(
                    """
                    UPDATE telegram_outbound_queue
                    SET status = 'QUEUED', retry_count = ?, next_attempt_at = ?, error_message = ?
                    WHERE queue_id = ?
                    """,
                    (new_count, next_time, error, queue_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE telegram_outbound_queue
                    SET status = 'FAILED', retry_count = ?, error_message = ?
                    WHERE queue_id = ?
                    """,
                    (new_count, error, queue_id),
                )
            conn.commit()

    def recover_in_flight(self) -> int:
        """Reset messages stuck in 'DELIVERING' state back to 'QUEUED' after application restart."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE telegram_outbound_queue
                SET status = 'QUEUED'
                WHERE status = 'DELIVERING'
                """
            )
            conn.commit()
            return cursor.rowcount

    def pending_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT count(*) FROM telegram_outbound_queue WHERE status IN ('QUEUED', 'DELIVERING')"
            ).fetchone()
            return row[0] if row else 0

    def get_item(self, queue_id: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM telegram_outbound_queue WHERE queue_id = ?",
                (queue_id,),
            ).fetchone()
            if not row:
                return None
            item = dict(row)
            if item["reply_markup"]:
                item["reply_markup"] = json.loads(item["reply_markup"])
            return item

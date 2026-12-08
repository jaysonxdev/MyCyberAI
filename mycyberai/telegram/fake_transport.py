"""In-memory fake Telegram transport for offline testing and simulations."""
import time
from typing import Any
from .transport import TelegramTransport


class FakeTelegramTransport(TelegramTransport):
    """Zero-network mock transport for fully deterministic testing."""

    def __init__(self, clock=time.time):
        self.clock = clock
        self.incoming_updates: list[dict[str, Any]] = []
        self.sent_messages: list[dict[str, Any]] = []
        self.edited_messages: list[dict[str, Any]] = []
        self.answered_callbacks: list[dict[str, Any]] = []
        self._next_update_id = 1000
        self._next_message_id = 5000
        self._fail_count = 0
        self._failure_exception: Exception | None = None
        self.closed = False

    def simulate_failure(self, count: int = 1, exc: Exception | None = None):
        """Simulate transient network failure for the next count API calls."""
        self._fail_count = count
        self._failure_exception = exc or ConnectionError("Simulated Telegram connection timeout")

    def _check_simulated_failure(self):
        if self._fail_count > 0:
            self._fail_count -= 1
            raise self._failure_exception or ConnectionError("Simulated Telegram API error")

    def enqueue_message(
        self,
        user_id: int,
        chat_id: int,
        text: str,
        update_id: int | None = None,
        message_id: int | None = None,
    ) -> int:
        """Enqueue an incoming user message for get_updates."""
        if update_id is None:
            update_id = self._next_update_id
            self._next_update_id += 1
        if message_id is None:
            message_id = self._next_message_id
            self._next_message_id += 1

        update = {
            "update_id": update_id,
            "message": {
                "message_id": message_id,
                "from": {"id": user_id, "is_bot": False, "first_name": "TestOperator"},
                "chat": {"id": chat_id, "type": "private"},
                "date": int(self.clock()),
                "text": text,
            },
        }
        self.incoming_updates.append(update)
        return update_id

    def enqueue_callback(
        self,
        user_id: int,
        chat_id: int,
        data: str,
        update_id: int | None = None,
        callback_id: str | None = None,
        message_id: int | None = None,
    ) -> int:
        """Enqueue an incoming callback query for get_updates."""
        if update_id is None:
            update_id = self._next_update_id
            self._next_update_id += 1
        if message_id is None:
            message_id = self._next_message_id
            self._next_message_id += 1
        if callback_id is None:
            callback_id = f"cb_{update_id}"

        update = {
            "update_id": update_id,
            "callback_query": {
                "id": callback_id,
                "from": {"id": user_id, "is_bot": False, "first_name": "TestOperator"},
                "message": {
                    "message_id": message_id,
                    "chat": {"id": chat_id, "type": "private"},
                    "date": int(self.clock()),
                },
                "data": data,
            },
        }
        self.incoming_updates.append(update)
        return update_id

    async def get_updates(
        self,
        offset: int | None = None,
        limit: int = 100,
        timeout: int = 30,
    ) -> list[dict[str, Any]]:
        self._check_simulated_failure()
        if offset is None:
            result = list(self.incoming_updates[:limit])
            self.incoming_updates = self.incoming_updates[limit:]
            return result

        result = [u for u in self.incoming_updates if u.get("update_id", 0) >= offset][:limit]
        # Remove returned updates from incoming list
        returned_ids = {u["update_id"] for u in result}
        self.incoming_updates = [u for u in self.incoming_updates if u.get("update_id") not in returned_ids]
        return result

    async def send_message(
        self,
        chat_id: int,
        text: str,
        parse_mode: str = "MarkdownV2",
        reply_markup: dict[str, Any] | None = None,
        disable_web_page_preview: bool = True,
    ) -> dict[str, Any]:
        self._check_simulated_failure()
        msg_id = self._next_message_id
        self._next_message_id += 1
        record = {
            "message_id": msg_id,
            "chat_id": chat_id,
            "text": text,
            "parse_mode": parse_mode,
            "reply_markup": reply_markup,
            "disable_web_page_preview": disable_web_page_preview,
            "timestamp": self.clock(),
        }
        self.sent_messages.append(record)
        return record

    async def edit_message_text(
        self,
        chat_id: int,
        message_id: int,
        text: str,
        parse_mode: str = "MarkdownV2",
        reply_markup: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._check_simulated_failure()
        record = {
            "chat_id": chat_id,
            "message_id": message_id,
            "text": text,
            "parse_mode": parse_mode,
            "reply_markup": reply_markup,
            "timestamp": self.clock(),
        }
        self.edited_messages.append(record)
        return record

    async def answer_callback_query(
        self,
        callback_query_id: str,
        text: str | None = None,
        show_alert: bool = False,
    ) -> bool:
        self._check_simulated_failure()
        record = {
            "callback_query_id": callback_query_id,
            "text": text,
            "show_alert": show_alert,
            "timestamp": self.clock(),
        }
        self.answered_callbacks.append(record)
        return True

    async def close(self) -> None:
        self.closed = True

    def clear(self):
        self.incoming_updates.clear()
        self.sent_messages.clear()
        self.edited_messages.clear()
        self.answered_callbacks.clear()
        self._fail_count = 0

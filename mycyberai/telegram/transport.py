"""Telegram transport abstract protocol."""
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class TelegramTransport(Protocol):
    """Abstract protocol for Telegram Bot API communication."""

    async def get_updates(
        self,
        offset: int | None = None,
        limit: int = 100,
        timeout: int = 30,
    ) -> list[dict[str, Any]]:
        """Fetch incoming updates via long polling."""
        ...

    async def send_message(
        self,
        chat_id: int,
        text: str,
        parse_mode: str = "MarkdownV2",
        reply_markup: dict[str, Any] | None = None,
        disable_web_page_preview: bool = True,
    ) -> dict[str, Any]:
        """Send a message to a chat."""
        ...

    async def edit_message_text(
        self,
        chat_id: int,
        message_id: int,
        text: str,
        parse_mode: str = "MarkdownV2",
        reply_markup: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Edit an existing message."""
        ...

    async def answer_callback_query(
        self,
        callback_query_id: str,
        text: str | None = None,
        show_alert: bool = False,
    ) -> bool:
        """Answer an incoming callback query."""
        ...

    async def close(self) -> None:
        """Close client connections."""
        ...

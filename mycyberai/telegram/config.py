"""Telegram subsystem configuration and feature flags."""
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


@dataclass(frozen=True)
class TelegramConfig:
    bot_token: str = field(default_factory=lambda: os.getenv("TELEGRAM_BOT_TOKEN", "").strip())
    authorized_user_id: int | None = field(
        default_factory=lambda: int(os.getenv("TELEGRAM_AUTHORIZED_USER_ID", "0"))
        if os.getenv("TELEGRAM_AUTHORIZED_USER_ID", "").strip().isdigit()
        else None
    )
    authorized_chat_id: int | None = field(
        default_factory=lambda: int(os.getenv("TELEGRAM_AUTHORIZED_CHAT_ID", "0"))
        if (
            os.getenv("TELEGRAM_AUTHORIZED_CHAT_ID", "").strip().lstrip("-").isdigit()
            and os.getenv("TELEGRAM_AUTHORIZED_CHAT_ID", "").strip() not in ("", "-")
        )
        else None
    )
    enabled: bool = field(
        default_factory=lambda: os.getenv("TELEGRAM_ENABLED", "0").strip().lower() in ("1", "true", "yes")
    )
    polling_interval_seconds: float = field(
        default_factory=lambda: float(os.getenv("TELEGRAM_POLLING_INTERVAL", "1.0"))
    )
    polling_timeout_seconds: int = field(
        default_factory=lambda: int(os.getenv("TELEGRAM_POLLING_TIMEOUT", "30"))
    )
    rate_limit_messages_per_sec: float = field(
        default_factory=lambda: float(os.getenv("TELEGRAM_RATE_LIMIT", "1.0"))
    )
    max_retries: int = field(
        default_factory=lambda: int(os.getenv("TELEGRAM_MAX_RETRIES", "5"))
    )
    backoff_base_seconds: float = field(
        default_factory=lambda: float(os.getenv("TELEGRAM_BACKOFF_BASE", "1.0"))
    )
    backoff_max_seconds: float = field(
        default_factory=lambda: float(os.getenv("TELEGRAM_BACKOFF_MAX", "60.0"))
    )
    secret_key: str = field(
        default_factory=lambda: os.getenv("TELEGRAM_SECRET_KEY", "default-offline-secret-key-32b-min")
    )
    database_path: str = field(
        default_factory=lambda: os.getenv("TELEGRAM_DATABASE", str(ROOT / "data" / "chats.sqlite3"))
    )

    def __post_init__(self):
        if self.enabled:
            if not self.bot_token:
                raise ValueError("Telegram bot_token must be provided when TELEGRAM_ENABLED is active")
            # Telegram bot token format: <number>:<string>
            if not re.match(r"^\d{6,14}:[A-Za-z0-9_-]{30,50}$", self.bot_token):
                raise ValueError("Telegram bot_token does not match valid Telegram Bot API token format")
            if not self.authorized_user_id or self.authorized_user_id <= 0:
                raise ValueError("TELEGRAM_AUTHORIZED_USER_ID must be a positive integer when enabled")
            if self.authorized_chat_id is None or self.authorized_chat_id == 0:
                raise ValueError("TELEGRAM_AUTHORIZED_CHAT_ID must be a non-zero integer when enabled")
        if not (0.05 <= self.polling_interval_seconds <= 60.0):
            raise ValueError("polling_interval_seconds must be between 0.05 and 60.0")
        if not (1 <= self.polling_timeout_seconds <= 60):
            raise ValueError("polling_timeout_seconds must be between 1 and 60")
        if not (0.1 <= self.rate_limit_messages_per_sec <= 30.0):
            raise ValueError("rate_limit_messages_per_sec must be between 0.1 and 30.0")
        if not (1 <= self.max_retries <= 20):
            raise ValueError("max_retries must be between 1 and 20")
        if not (0.05 <= self.backoff_base_seconds <= 10.0):
            raise ValueError("backoff_base_seconds must be between 0.05 and 10.0")
        if not (1.0 <= self.backoff_max_seconds <= 3600.0):
            raise ValueError("backoff_max_seconds must be between 1.0 and 3600.0")
        if not self.secret_key or len(self.secret_key) < 16:
            raise ValueError("secret_key must be at least 16 characters for cryptographic signing")

    @classmethod
    def offline_test_config(
        cls,
        user_id: int = 123456789,
        chat_id: int = 987654321,
        secret_key: str = "test-secret-key-at-least-32-chars-long!",
        database_path: str = ":memory:",
        **kwargs,
    ) -> "TelegramConfig":
        """Convenience constructor for deterministic offline testing."""
        return cls(
            bot_token="123456789:ABCdefGHIjklMNOpqrSTUvwxYZ_01234567",
            authorized_user_id=user_id,
            authorized_chat_id=chat_id,
            enabled=True,
            secret_key=secret_key,
            database_path=database_path,
            **kwargs,
        )

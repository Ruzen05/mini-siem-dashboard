"""Runtime configuration for Mini SIEM."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()


class SiemConfig(BaseModel):
    """Settings for SQLite event store and correlation rule windows."""

    db_path: Path = Field(default_factory=lambda: Path("data/siem.db"))
    api_key: str | None = None
    alert_window_seconds: int = Field(default=300, ge=1)
    burst_threshold: int = Field(default=5, ge=2)

    @classmethod
    def from_env(cls) -> SiemConfig:
        """Load configuration from environment variables."""
        key = os.getenv("SIEM_API_KEY", "").strip() or None
        return cls(
            db_path=Path(os.getenv("SIEM_DB_PATH", "data/siem.db")),
            api_key=key,
            alert_window_seconds=int(os.getenv("SIEM_ALERT_WINDOW_SECONDS", "300")),
            burst_threshold=int(os.getenv("SIEM_BURST_THRESHOLD", "5")),
        )

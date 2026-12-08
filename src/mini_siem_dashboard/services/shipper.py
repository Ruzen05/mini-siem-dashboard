"""Python logging handler & HTTP shipper SDK so scripts stream logs into Mini SIEM."""

from __future__ import annotations

import logging

import httpx


class SiemLogHandler(logging.Handler):
    """Standard-library logging.Handler forwarding logs to Mini SIEM `/api/ingest`."""

    def __init__(
        self,
        endpoint_url: str,
        source: str,
        host: str = "localhost",
        client: httpx.Client | None = None,
    ) -> None:
        super().__init__()
        self.endpoint_url = endpoint_url.rstrip("/")
        self.source = source
        self.host = host
        self._client = client or httpx.Client(timeout=2.0)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            payload = {
                "source": self.source,
                "host": self.host,
                "lines": [f"level={record.levelname.lower()} msg={self.format(record)!r}"],
            }
            self._client.post(self.endpoint_url, json=payload)
        except Exception:
            self.handleError(record)

"""FastAPI searchable SIEM dashboard and multi-script ingestion API."""

from __future__ import annotations

import html
from typing import Annotated

from fastapi import FastAPI, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from mini_siem_dashboard.config import SiemConfig
from mini_siem_dashboard.services.correlator import SiemEngine


class IngestRequest(BaseModel):
    """Batch of raw log lines submitted by a remote script or daemon."""

    source: str = "script"
    host: str = "localhost"
    lines: list[str]


def create_web_app(config: SiemConfig | None = None) -> FastAPI:
    """Create the searchable Mini SIEM FastAPI dashboard application."""
    cfg = config or SiemConfig.from_env()
    engine = SiemEngine(config=cfg)
    app = FastAPI(title="Mini SIEM Dashboard", version="0.1.0")
    app.state.engine = engine

    @app.get("/", response_class=HTMLResponse)
    def dashboard(
        q: Annotated[str | None, Query()] = None,
        source: Annotated[str | None, Query()] = None,
        severity: Annotated[str | None, Query()] = None,
    ) -> str:
        stats = engine.storage.stats()
        events = engine.storage.search_events(
            query=q or None,
            source=source or None,
            severity=severity or None,
            limit=100,
        )
        alerts = engine.storage.list_alerts(limit=15)
        ev_rows = (
            "".join(
                f"<tr><td>{html.escape(e.severity.upper())}</td>"
                f"<td>{html.escape(e.source)}</td>"
                f"<td>{html.escape(e.actor_ip or '-')}</td>"
                f"<td>{html.escape(e.message)}</td></tr>"
                for e in events
            )
            or "<tr><td colspan='4'>No matching events</td></tr>"
        )

        alert_items = (
            "".join(
                f"<li><strong>[{html.escape(a.severity.upper())}] "
                f"{html.escape(a.rule_name)}</strong>"
                f" ({html.escape(a.source)}) - {html.escape(a.description)}</li>"
                for a in alerts
            )
            or "<li>No active correlation alerts</li>"
        )

        q_val = html.escape(q or "")
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>Mini SIEM Dashboard</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:1040px;margin:2rem auto;"
            "padding:0 1rem;background:#0f172a;color:#e2e8f0}input,select,button{padding:.45rem;"
            "border-radius:6px;border:1px solid #334155;background:#1e293b;color:#f8fafc}"
            "table{width:100%;border-collapse:collapse;margin:1rem 0}th,td{border:1px solid "
            "#334155;padding:.5rem;text-align:left}th{background:#1e293b}</style></head><body>"
            "<h1>Mini SIEM Search Dashboard</h1>"
            f"<p>Total Events: <strong>{stats['total_events']}</strong> | "
            f"Total Alerts: <strong>{stats['total_alerts']}</strong></p>"
            "<form method='get' action='/'>"
            f"<input type='text' name='q' placeholder='Search logs...' value='{q_val}' /> "
            "<button type='submit'>Search</button></form>"
            f"<h2>Correlation Alerts</h2><ul>{alert_items}</ul>"
            "<h2>Collected Log Stream</h2><table><thead><tr><th>Severity</th><th>Source</th>"
            "<th>Actor IP</th><th>Message</th></tr></thead>"
            f"<tbody>{ev_rows}</tbody></table></body></html>"
        )

    @app.post("/api/ingest")
    def ingest(payload: IngestRequest) -> dict[str, object]:
        res = engine.ingest_raw_lines(
            payload.lines,
            source=payload.source,
            host=payload.host,
        )
        return res.model_dump(mode="json")

    @app.get("/api/events")
    def search_events(
        q: str | None = None,
        source: str | None = None,
        severity: str | None = None,
        actor_ip: str | None = None,
        limit: int = 100,
    ) -> dict[str, object]:
        found = engine.storage.search_events(
            query=q,
            source=source,
            severity=severity,
            actor_ip=actor_ip,
            limit=limit,
        )
        return {"count": len(found), "events": [e.model_dump(mode="json") for e in found]}

    @app.get("/api/alerts")
    def get_alerts(limit: int = 50) -> dict[str, object]:
        return {
            "alerts": [a.model_dump(mode="json") for a in engine.storage.list_alerts(limit=limit)]
        }

    @app.get("/api/stats")
    def get_stats() -> dict[str, object]:
        return engine.storage.stats()

    return app

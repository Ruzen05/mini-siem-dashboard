"""SQLite searchable log storage supporting text queries, facets, and correlation state."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path

from mini_siem_dashboard.models import NormalizedEvent, SiemAlert


class SiemStorage:
    """Thread-safe SQLite backend storing normalized logs and SIEM alerts."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    host TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    actor_ip TEXT,
                    message TEXT NOT NULL,
                    tags TEXT NOT NULL DEFAULT '[]',
                    raw TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);
                CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
                CREATE INDEX IF NOT EXISTS idx_events_ip ON events(actor_ip);

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    source TEXT NOT NULL,
                    actor_ip TEXT,
                    description TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def insert_event(self, ev: NormalizedEvent) -> NormalizedEvent:
        """Persist a normalized log event."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO events
                    (source, host, severity, actor_ip, message, tags, raw, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev.source,
                    ev.host,
                    ev.severity,
                    ev.actor_ip,
                    ev.message,
                    json.dumps(ev.tags),
                    ev.raw,
                    ev.timestamp.isoformat(),
                ),
            )
            ev.id = cur.lastrowid
        return ev

    def search_events(
        self,
        query: str | None = None,
        source: str | None = None,
        severity: str | None = None,
        actor_ip: str | None = None,
        limit: int = 100,
    ) -> list[NormalizedEvent]:
        """Search events with optional keyword substring and metadata filters."""
        clauses: list[str] = []
        params: list[object] = []

        if query:
            clauses.append("(message LIKE ? OR raw LIKE ?)")
            like = f"%{query}%"
            params.extend([like, like])
        if source:
            clauses.append("source = ?")
            params.append(source)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if actor_ip:
            clauses.append("actor_ip = ?")
            params.append(actor_ip)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM events {where} ORDER BY id DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()

        return [
            NormalizedEvent(
                id=r["id"],
                source=r["source"],
                host=r["host"],
                severity=r["severity"],
                actor_ip=r["actor_ip"],
                message=r["message"],
                tags=json.loads(r["tags"]),
                raw=r["raw"],
                timestamp=datetime.fromisoformat(r["timestamp"]),
            )
            for r in rows
        ]

    def insert_alert(self, alert: SiemAlert) -> SiemAlert:
        """Persist a correlation or signature alert."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (rule_name, severity, source, actor_ip, description, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.rule_name,
                    alert.severity,
                    alert.source,
                    alert.actor_ip,
                    alert.description,
                    alert.created_at.isoformat(),
                ),
            )
            alert.id = cur.lastrowid
        return alert

    def list_alerts(self, limit: int = 50) -> list[SiemAlert]:
        """Retrieve recent SIEM alerts."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            SiemAlert(
                id=r["id"],
                rule_name=r["rule_name"],
                severity=r["severity"],
                source=r["source"],
                actor_ip=r["actor_ip"],
                description=r["description"],
                created_at=datetime.fromisoformat(r["created_at"]),
            )
            for r in rows
        ]

    def stats(self) -> dict[str, object]:
        """Aggregate event counts by source, severity, and active alert volume."""
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            alert_cnt = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            by_source = {
                r["source"]: r["cnt"]
                for r in conn.execute(
                    "SELECT source, COUNT(*) AS cnt FROM events GROUP BY source ORDER BY cnt DESC"
                ).fetchall()
            }
            by_severity = {
                r["severity"]: r["cnt"]
                for r in conn.execute(
                    "SELECT severity, COUNT(*) AS cnt FROM events GROUP BY severity"
                ).fetchall()
            }
        return {
            "total_events": int(total),
            "total_alerts": int(alert_cnt),
            "by_source": by_source,
            "by_severity": by_severity,
        }

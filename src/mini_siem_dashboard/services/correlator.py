"""Correlation rules engine detecting signatures, burst errors, and multi-source IPs."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta

from mini_siem_dashboard.config import SiemConfig
from mini_siem_dashboard.models import IngestBatchResult, NormalizedEvent, SiemAlert
from mini_siem_dashboard.services.normalizer import normalize_log_record
from mini_siem_dashboard.services.storage import SiemStorage

THREAT_SIGNATURES: list[tuple[str, str, str]] = [
    ("sql_injection_probe", "critical", "union select"),
    ("sql_injection_probe", "critical", "' or '1'='1"),
    ("privilege_escalation", "critical", "sudo: authentication failure"),
    ("root_bruteforce", "high", "failed password for root"),
    ("path_traversal", "high", "../etc/passwd"),
]


class SiemEngine:
    """Ingests logs from multiple scripts, indexes them, and runs security correlation rules."""

    def __init__(self, config: SiemConfig | None = None) -> None:
        self.config = config or SiemConfig.from_env()
        self.storage = SiemStorage(self.config.db_path)
        self._ip_error_windows: dict[str, deque[datetime]] = defaultdict(deque)
        self._ip_sources: dict[str, set[str]] = defaultdict(set)

    def ingest_raw_lines(
        self,
        lines: list[str],
        source: str = "script",
        host: str = "localhost",
    ) -> IngestBatchResult:
        """Normalize raw lines, store events, and evaluate correlation rules."""
        events = [
            normalize_log_record(line, default_source=source, default_host=host)
            for line in lines
            if line.strip()
        ]
        return self.ingest_events(events)

    def ingest_events(self, events: list[NormalizedEvent]) -> IngestBatchResult:
        """Persist pre-normalized events and evaluate alert triggers."""
        triggered: list[SiemAlert] = []
        for ev in events:
            saved = self.storage.insert_event(ev)
            triggered.extend(self._evaluate(saved))
        return IngestBatchResult(events_ingested=len(events), alerts_triggered=triggered)

    def _evaluate(self, ev: NormalizedEvent) -> list[SiemAlert]:
        alerts: list[SiemAlert] = []
        low_msg = f"{ev.message} {ev.raw}".lower()

        # 1. Threat signature matching
        for rule_name, sev, needle in THREAT_SIGNATURES:
            if needle in low_msg:
                alert = self.storage.insert_alert(
                    SiemAlert(
                        rule_name=rule_name,
                        severity=sev,  # type: ignore[arg-type]
                        source=ev.source,
                        actor_ip=ev.actor_ip,
                        description=(
                            f"Signature '{needle}' matched in {ev.source}: {ev.message[:120]}"
                        ),
                    )
                )
                alerts.append(alert)
                break

        # 2. Sliding-window error/warning burst per actor_ip
        if ev.actor_ip and ev.severity in {"critical", "error", "warning"}:
            now = datetime.now(UTC)
            bucket = self._ip_error_windows[ev.actor_ip]
            bucket.append(now)
            cutoff = now - timedelta(seconds=self.config.alert_window_seconds)
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.config.burst_threshold:
                alert = self.storage.insert_alert(
                    SiemAlert(
                        rule_name="ip_anomaly_burst",
                        severity="high",
                        source=ev.source,
                        actor_ip=ev.actor_ip,
                        description=(
                            f"IP {ev.actor_ip} generated {len(bucket)} warnings/errors "
                            f"within {self.config.alert_window_seconds}s"
                        ),
                    )
                )
                alerts.append(alert)
                bucket.clear()

            # 3. Cross-source suspicious IP correlation
            seen_sources = self._ip_sources[ev.actor_ip]
            if ev.source not in seen_sources:
                seen_sources.add(ev.source)
                if len(seen_sources) >= 2:
                    alert = self.storage.insert_alert(
                        SiemAlert(
                            rule_name="cross_source_suspicious_ip",
                            severity="medium",
                            source=ev.source,
                            actor_ip=ev.actor_ip,
                            description=(
                                f"IP {ev.actor_ip} triggered alerts across multiple scripts: "
                                f"{', '.join(sorted(seen_sources))}"
                            ),
                        )
                    )
                    alerts.append(alert)

        return alerts


def seed_demo_telemetry(engine: SiemEngine) -> IngestBatchResult:
    """Populate logs from three different scripts (auth, web-api, backup-cron)."""
    auth_logs = [
        "Failed password for root from 203.0.113.99 port 51234 ssh2",
        "sudo: authentication failure from 203.0.113.99 user=deploy",
    ]
    web_logs = [
        "203.0.113.99 - - [08/Dec/2026:10:01:00 +0000] \"GET /login?id=1' OR '1'='1 HTTP/1.1\" 403",
        '198.51.100.12 - - [08/Dec/2026:10:02:00 +0000] "GET /health HTTP/1.1" 200',
    ]
    backup_logs = [
        '{"level":"info","message":"Nightly backup snapshot ok","tags":["backup"]}',
        'level=warning ip=203.0.113.99 msg="Blocked unauthorized backup bucket probe"',
    ]

    r1 = engine.ingest_raw_lines(auth_logs, source="ssh-watcher", host="bastion-01")
    r2 = engine.ingest_raw_lines(web_logs, source="api-gateway", host="web-01")
    r3 = engine.ingest_raw_lines(backup_logs, source="backup-cron", host="db-01")
    return IngestBatchResult(
        events_ingested=r1.events_ingested + r2.events_ingested + r3.events_ingested,
        alerts_triggered=r1.alerts_triggered + r2.alerts_triggered + r3.alerts_triggered,
    )

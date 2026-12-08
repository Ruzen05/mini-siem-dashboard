"""Tests for multi-format log normalization, cross-source correlation, API, shipper, and CLI."""

from __future__ import annotations

import logging
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from mini_siem_dashboard.cli import app as cli_app
from mini_siem_dashboard.config import SiemConfig
from mini_siem_dashboard.services.correlator import SiemEngine, seed_demo_telemetry
from mini_siem_dashboard.services.normalizer import normalize_log_record
from mini_siem_dashboard.services.shipper import SiemLogHandler
from mini_siem_dashboard.web import create_web_app


def test_normalizer_handles_json_http_kv_and_plain() -> None:
    ev_json = normalize_log_record(
        '{"level":"error","message":"DB timeout from 10.0.0.5","tags":["db"]}',
        default_source="worker",
    )
    assert ev_json.severity == "error"
    assert ev_json.actor_ip == "10.0.0.5"
    assert ev_json.tags == ["db"]

    ev_http = normalize_log_record(
        '203.0.113.10 - - [08/Dec/2026:12:00:00 +0000] "GET /admin HTTP/1.1" 403 128',
        default_source="nginx",
    )
    assert ev_http.severity == "warning"
    assert ev_http.actor_ip == "203.0.113.10"

    ev_kv = normalize_log_record(
        'level=critical ip=198.51.100.7 msg="Privilege escalation attempt"',
        default_source="audit",
    )
    assert ev_kv.severity == "critical"
    assert ev_kv.actor_ip == "198.51.100.7"


def test_correlation_engine_cross_source_burst_and_search(tmp_path: Path) -> None:
    cfg = SiemConfig(db_path=tmp_path / "siem.db", burst_threshold=4)
    engine = SiemEngine(config=cfg)
    seed_res = seed_demo_telemetry(engine)

    assert seed_res.events_ingested == 6
    rules = {a.rule_name for a in seed_res.alerts_triggered}
    assert "root_bruteforce" in rules
    assert "sql_injection_probe" in rules
    assert "cross_source_suspicious_ip" in rules

    matched = engine.storage.search_events(query="backup", source="backup-cron")
    assert len(matched) == 2

    # Trigger burst alert from single IP
    burst_res = engine.ingest_raw_lines(
        [f"Failed auth from 192.0.2.50 attempt {i}" for i in range(4)],
        source="api-auth",
    )
    assert any(a.rule_name == "ip_anomaly_burst" for a in burst_res.alerts_triggered)


def test_web_api_log_shipper_and_cli(tmp_path: Path) -> None:
    cfg = SiemConfig(db_path=tmp_path / "web_siem.db")
    web_app = create_web_app(config=cfg)
    client = TestClient(web_app)

    # Wire Python logging handler into TestClient via httpx transport
    def forward_to_testclient(request: httpx.Request) -> httpx.Response:
        r = client.post(request.url.path, content=request.content, headers=dict(request.headers))
        return httpx.Response(r.status_code, content=r.content, headers=dict(r.headers))

    shipper = SiemLogHandler(
        endpoint_url="http://testserver/api/ingest",
        source="billing-job",
        client=httpx.Client(transport=httpx.MockTransport(forward_to_testclient)),
    )
    logger = logging.getLogger("test_siem_shipper")
    logger.setLevel(logging.INFO)
    logger.addHandler(shipper)
    logger.error("Payment gateway denied for card token 198.51.100.9")
    logger.removeHandler(shipper)

    ev_resp = client.get("/api/events", params={"source": "billing-job"}).json()
    assert ev_resp["count"] == 1
    assert client.get("/").status_code == 200
    assert client.get("/api/stats").json()["total_events"] == 1

    runner = CliRunner()
    res_seed = runner.invoke(cli_app, ["seed-demo", "--db-path", str(tmp_path / "cli.db")])
    assert res_seed.exit_code == 0
    res_search = runner.invoke(
        cli_app,
        ["search", "203.0.113.99", "--db-path", str(tmp_path / "cli.db")],
    )
    assert res_search.exit_code == 0
    assert "203.0.113.99" in res_search.output

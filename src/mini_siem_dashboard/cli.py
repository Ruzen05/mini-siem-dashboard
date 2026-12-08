"""Typer + Rich CLI for ingesting logs, querying events, and running Mini SIEM."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from mini_siem_dashboard.config import SiemConfig
from mini_siem_dashboard.services.correlator import SiemEngine, seed_demo_telemetry
from mini_siem_dashboard.web import create_web_app

app = typer.Typer(
    name="mini-siem",
    help="Collect, normalize, correlate, and search logs from multiple scripts.",
    no_args_is_help=True,
)
console = Console()


def _make_engine(db_path: Path | None) -> SiemEngine:
    cfg = SiemConfig.from_env()
    if db_path is not None:
        cfg = cfg.model_copy(update={"db_path": db_path})
    return SiemEngine(config=cfg)


@app.command()
def ingest(
    log_file: Annotated[Path, typer.Argument(help="Log file produced by a script or daemon")],
    source: Annotated[str, typer.Option()] = "script",
    host: Annotated[str, typer.Option()] = "localhost",
    db_path: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Ingest and correlate all lines from a log file."""
    engine = _make_engine(db_path)
    lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
    res = engine.ingest_raw_lines(lines, source=source, host=host)
    console.print(
        f"[green]Ingested {res.events_ingested} events[/green] from [cyan]{source}[/cyan]; "
        f"triggered [red]{len(res.alerts_triggered)}[/red] alerts."
    )


@app.command()
def search(
    query: Annotated[str | None, typer.Argument(help="Substring search query")] = None,
    source: Annotated[str | None, typer.Option()] = None,
    severity: Annotated[str | None, typer.Option()] = None,
    limit: Annotated[int, typer.Option()] = 50,
    db_path: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Query collected SIEM events by keyword, source script, or severity."""
    engine = _make_engine(db_path)
    events = engine.storage.search_events(
        query=query,
        source=source,
        severity=severity,
        limit=limit,
    )
    table = Table(title=f"SIEM Events ({len(events)} matched)")
    table.add_column("Severity")
    table.add_column("Source", style="cyan")
    table.add_column("IP")
    table.add_column("Message")
    for e in events:
        table.add_row(e.severity.upper(), e.source, e.actor_ip or "-", e.message)
    console.print(table)


@app.command("seed-demo")
def seed_demo(db_path: Annotated[Path | None, typer.Option()] = None) -> None:
    """Populate SQLite with realistic multi-script demo events and correlation alerts."""
    engine = _make_engine(db_path)
    res = seed_demo_telemetry(engine)
    console.print(
        f"[green]Seeded {res.events_ingested} multi-source events[/green]; "
        f"alerts triggered: [red]{len(res.alerts_triggered)}[/red]."
    )


@app.command()
def serve(
    host: Annotated[str, typer.Option()] = "127.0.0.1",
    port: Annotated[int, typer.Option()] = 8000,
) -> None:
    """Start the FastAPI searchable SIEM dashboard and collector API."""
    uvicorn.run(create_web_app(), host=host, port=port)

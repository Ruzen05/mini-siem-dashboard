# mini-siem-dashboard

[![CI](https://github.com/Ruzen05/mini-siem-dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruzen05/mini-siem-dashboard/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

A lightweight Mini SIEM (Security Information & Event Management) system that collects logs from multiple Python scripts and services via HTTP (`SiemLogHandler`) or file ingestion, normalizes heterogeneous formats into structured events, correlates security anomalies across sources, and surfaces everything in one searchable FastAPI dashboard and Rich CLI.

## Architecture

```mermaid
flowchart LR
    S1["Auth Script / Syslog"] --> Ingest["Collector (/api/ingest or CLI)"]
    S2["Web Gateway Access Logs"] --> Ingest
    S3["Python Logging (SiemLogHandler)"] --> Ingest
    Ingest --> Norm["Log Normalizer (JSON / KV / HTTP / Plain)"]
    Norm --> DB["SQLite Searchable Event Vault"]
    Norm --> Corr["Correlation Engine (Signatures / Burst / Cross-Source IP)"]
    Corr --> Alerts["SIEM Alerts Feed"]
    DB --> UI["FastAPI Search Dashboard & Rich CLI"]
```

## Quickstart

```bash
uv sync --dev

# Seed multi-script demo telemetry and inspect results
uv run mini-siem seed-demo
uv run mini-siem search --severity critical

# Launch searchable SIEM web dashboard on http://127.0.0.1:8000
uv run mini-siem serve
```

## Running Tests

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```

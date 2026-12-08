"""Multi-format log parser normalizing JSON, key=value, HTTP access, and raw lines."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime

from mini_siem_dashboard.models import NormalizedEvent, Severity

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_KV_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')
_HTTP_RE = re.compile(
    r'^(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([^"]+)"\s+(\d{3})\b'
)

_LEVEL_MAP: dict[str, Severity] = {
    "critical": "critical",
    "fatal": "critical",
    "alert": "critical",
    "emerg": "critical",
    "error": "error",
    "err": "error",
    "warn": "warning",
    "warning": "warning",
    "info": "info",
    "notice": "info",
    "debug": "debug",
}


def _normalize_severity(raw_level: str | None, text: str) -> Severity:
    if raw_level:
        mapped = _LEVEL_MAP.get(raw_level.strip().lower())
        if mapped:
            return mapped
    low = text.lower()
    if any(k in low for k in ("critical", "fatal", "breach", "exploit")):
        return "critical"
    if any(k in low for k in ("error", "exception", "traceback", "failed", "denied")):
        return "error"
    if any(k in low for k in ("warn", "unauthorized", "invalid", "retry")):
        return "warning"
    return "info"


def normalize_log_record(
    raw_line: str,
    default_source: str = "script",
    default_host: str = "localhost",
) -> NormalizedEvent:
    """Parse JSON, structured key=value, HTTP access, or free-text log lines."""
    text = raw_line.strip()
    if not text:
        return NormalizedEvent(source=default_source, host=default_host, message="")

    # 1. JSON log line
    if text.startswith("{") and text.endswith("}"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                msg = str(obj.get("message") or obj.get("msg") or text)
                sev = _normalize_severity(obj.get("severity") or obj.get("level"), msg)
                ip = obj.get("actor_ip") or obj.get("ip") or obj.get("client_ip")
                if not ip:
                    m_ip = _IP_RE.search(msg)
                    ip = m_ip.group(1) if m_ip else None
                tags = obj.get("tags")
                tag_list = [str(t) for t in tags] if isinstance(tags, list) else []
                return NormalizedEvent(
                    source=str(obj.get("source") or default_source),
                    host=str(obj.get("host") or default_host),
                    severity=sev,
                    actor_ip=str(ip) if ip else None,
                    message=msg,
                    tags=tag_list,
                    raw=text,
                    timestamp=datetime.now(UTC),
                )
        except json.JSONDecodeError:
            pass

    # 2. Apache / Nginx HTTP access log
    m_http = _HTTP_RE.match(text)
    if m_http:
        ip, req_line, status_s = m_http.groups()
        status = int(status_s)
        sev: Severity = (
            "error" if status >= 500 else "warning" if status in {401, 403, 429} else "info"
        )
        return NormalizedEvent(
            source=default_source,
            host=default_host,
            severity=sev,
            actor_ip=ip,
            message=f'HTTP {status} "{req_line}"',
            tags=["http", f"status:{status}"],
            raw=text,
        )

    # 3. Structured key=value line
    kv_pairs = {k.lower(): v.strip('"') for k, v in _KV_RE.findall(text)}
    if kv_pairs and ("msg" in kv_pairs or "message" in kv_pairs or "level" in kv_pairs):
        msg = kv_pairs.get("msg") or kv_pairs.get("message") or text
        ip = kv_pairs.get("ip") or kv_pairs.get("src") or kv_pairs.get("actor_ip")
        if not ip:
            m_ip = _IP_RE.search(text)
            ip = m_ip.group(1) if m_ip else None
        sev = _normalize_severity(kv_pairs.get("level") or kv_pairs.get("severity"), msg)
        return NormalizedEvent(
            source=kv_pairs.get("source", default_source),
            host=kv_pairs.get("host", default_host),
            severity=sev,
            actor_ip=ip,
            message=msg,
            tags=["kv"],
            raw=text,
        )

    # 4. Fallback plain syslog / Python log line
    m_ip = _IP_RE.search(text)
    return NormalizedEvent(
        source=default_source,
        host=default_host,
        severity=_normalize_severity(None, text),
        actor_ip=m_ip.group(1) if m_ip else None,
        message=text,
        tags=[],
        raw=text,
    )

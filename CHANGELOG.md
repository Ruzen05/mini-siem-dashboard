# Changelog

## 0.1.0 - 2026-12-08

- Initial release of `mini-siem-dashboard`.
- Added multi-format log normalizer (JSON, key=value, syslog, HTTP access logs, plain text).
- Added correlation engine detecting threat signatures, burst errors, and multi-source IP activity.
- Added SQLite searchable event store, Python `SiemLogHandler` shipper SDK, Rich CLI, and FastAPI SIEM UI.

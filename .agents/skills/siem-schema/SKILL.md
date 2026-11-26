---
name: siem-schema
description: Enforces the SQLite schema and normalized log JSON contract across parser, detector, and API files. Use when editing database, parser, detector, or API routes.
---
# SIEM Data Contract
- Stack: Python + FastAPI + SQLite (`siem.db`) + pandas
- Database file: `siem.db` (SQLite3)
- `normalized_logs`: `id`, `timestamp` (ISO-8601), `source_type` (`ssh` | `nginx`), `source_ip`, `username`, `event_type`, `status`, `path`, `raw_log`
- `alerts`: `id`, `created_at`, `rule_name`, `source_ip`, `severity` (`LOW` | `MEDIUM` | `HIGH` | `CRITICAL`), `abuse_score` (int), `event_count` (int), `status` (`Open` | `True Positive` | `False Positive`), `summary`, `sample_logs` (JSON array)
- `ip_cache`: `ip` (PK), `abuse_score`, `country`, `checked_at`
- Keep functions modular and concise; avoid unnecessary boilerplate comments.

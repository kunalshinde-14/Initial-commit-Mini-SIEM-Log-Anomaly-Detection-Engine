# Mini-SIEM

A lightweight, local Security Information and Event Management (SIEM) and SOC triage dashboard built with **Python**, **FastAPI**, **SQLite (`siem.db`)**, and a zero-build **Tailwind CSS + Vanilla JS** frontend.

## Dashboard Preview

**Command-Center SOC Threat Console & Tactical Telemetry**

![Mini-SIEM Command-Center Dashboard](docs/dashboard.jpg)

**MITRE ATT&CK & Threat Score Alert Table**

![Mini-SIEM MITRE ATT&CK Alert Table](docs/threat-table.png)

**SOAR Evidence & Raw Log Drawer**

![Mini-SIEM Evidence Drawer](docs/evidence-drawer.png)

---

## Architecture Overview

```text
auth.log / nginx_access.log
        │
        ▼
┌───────────────────────────────┐
│ 1. Log Normalization          │  parser.py → database.py (siem.db: normalized_logs)
└───────────────┬───────────────┘
                │
                ▼
┌───────────────────────────────┐
│ 2. Rule Engine & Dedup        │  detector.py (10-min clustering & alert deduplication)
└───────────────┬───────────────┘
                │
                ▼
┌───────────────────────────────┐
│ 3. AbuseIPDB Threat Intel     │  detector.py → AbuseIPDB v2 API (24h cache in ip_cache)
└───────────────┬───────────────┘
                │
                ▼
┌───────────────────────────────┐
│ 4. FastAPI Triage UI          │  main.py + index.html (KPIs, filters, raw log drawer)
└───────────────────────────────┘
```

1. **Log Normalization (`parser.py`, `database.py`)**
   Parses Linux `auth.log` (SSH) and Nginx `access.log` lines into a unified `normalized_logs` table in `siem.db` with ISO-8601 timestamps, `source_type` (`ssh` | `nginx`), `source_ip`, `username`, `event_type`, `status`, `path`, and `raw_log`.
2. **Rule Engine & Deduplication (`detector.py`)**
   Evaluates normalized events in chronological order, groups matching activity into 10-minute windows (`DEDUP_WINDOW`), and suppresses duplicate alerts for the same `(rule_name, source_ip)` within 10 minutes.
3. **AbuseIPDB Threat Intel (`detector.py`, `ip_cache`)**
   Enriches external source IPs via the AbuseIPDB v2 `/check` endpoint using `ABUSEIPDB_API_KEY` (loaded from `.env` or the environment) and caches results in `ip_cache` for 24 hours. Private/loopback IPs and unconfigured environments safely fall back to `0` (`LOCAL` / `UNKNOWN`).
4. **FastAPI Triage UI (`main.py`, `index.html`)**
   Serves the dark-mode SOC dashboard at `/` and provides REST endpoints to ingest logs (`POST /ingest`), query/filter alerts (`GET /alerts`), and update triage status (`PATCH /alerts/{alert_id}` between `Open`, `True Positive`, and `False Positive`).

---

## Quickstart Setup

### 1. Install Dependencies

```bash
pip install fastapi uvicorn pydantic python-multipart
```

### 2. (Optional) Configure AbuseIPDB Enrichment

Create a `.env` file in the project root to enable live IP reputation lookups:

```env
ABUSEIPDB_API_KEY=your_api_key_here
```

### 3. Parse Sample Logs & Run Detection

```bash
python parser.py
python detector.py
```

This initializes `siem.db`, ingests `sample_logs/auth.log` and `sample_logs/nginx_access.log`, and generates initial alerts.

### 4. Start the Triage Dashboard

```bash
python main.py
```

Open **http://127.0.0.1:8000** in your browser.

---

## Sample Detection Rules

| Rule Name | Source | Detection Logic | Window | Severity |
| :--- | :--- | :--- | :--- | :--- |
| **SSH Brute Force** | `ssh` | `>= 5` failed SSH logins for the same `(source_ip, username)` | 10 min | `HIGH` (`CRITICAL` at `>= 10`) |
| **Credential Stuffing** | `ssh` | `>= 4` distinct usernames with failed SSH logins from one `source_ip` | 10 min | `HIGH` (`CRITICAL` at `>= 10` users) |
| **SQL Injection** | `nginx` | Request `path` (raw or URL-decoded) matches SQLi patterns (`UNION SELECT`, `' OR 1=1`, `SLEEP(`, `INFORMATION_SCHEMA`, etc.) | 10 min | `CRITICAL` |
| **Directory Traversal** | `nginx` | Request `path` (raw or URL-decoded) matches traversal patterns (`../`, `%2e%2e/`, `/etc/passwd`, `/proc/self`, `win.ini`, etc.) | 10 min | `HIGH` |

---

## API Endpoints

- `GET /` — Serves the SOC triage dashboard (`index.html`).
- `POST /ingest` — Ingests uploaded log files (`multipart/form-data`), JSON payloads (`logs`, `auth_log`, `nginx_log`), or reloads `sample_logs/`, then runs detection.
- `GET /alerts` — Lists alerts joined with `ip_cache` country data; supports `status`, `severity`, `rule_name`, `source_ip`, and `search` query filters.
- `PATCH /alerts/{alert_id}` — Updates an alert's triage status (`Open`, `True Positive`, `False Positive`).

---

## Project Structure

```text
├── main.py              # FastAPI app & REST routes
├── database.py          # SQLite schema & helpers (siem.db)
├── parser.py            # SSH auth.log & Nginx access.log normalizer
├── detector.py          # Rule engine, 10m deduplication & AbuseIPDB enrichment
├── index.html           # Single-file SOC triage dashboard
└── sample_logs/
    ├── auth.log         # Sample SSH logs with brute-force & stuffing bursts
    └── nginx_access.log # Sample Nginx logs with SQLi & traversal payloads
```

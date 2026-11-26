from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import urllib.error
import urllib.parse
import urllib.request

from database import DB_PATH, get_connection, init_db

BASE_DIR = Path(__file__).resolve().parent
ENV_PATH = BASE_DIR / ".env"
DEDUP_WINDOW = timedelta(minutes=10)
CACHE_TTL = timedelta(hours=24)

SQLI_RE = re.compile(
    r"(?i)("
    r"\bunion\s+(?:all\s+)?select\b|"
    r"(?:'|\"|%27|%22)\s*(?:or|and)\s+\d+\s*=\s*\d+|"
    r"\bor\s+1\s*=\s*1\b|"
    r"\b(?:select\s+.+\s+from|insert\s+into|drop\s+table|update\s+\w+\s+set|information_schema)\b|"
    r"(?:sleep|benchmark)\s*\(|waitfor\s+delay"
    r")"
)

TRAVERSAL_RE = re.compile(
    r"(?i)("
    r"\.\.(?:/|\\|%2f|%5c)|"
    r"%2e%2e(?:/|\\|%2f|%5c)|"
    r"/etc/(?:passwd|shadow)|/proc/self|win\.ini|boot\.ini"
    r")"
)


def _load_env(env_path: Path = ENV_PATH) -> None:
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _parse_ts(ts_str: str) -> datetime:
    dt = datetime.fromisoformat(ts_str)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _local_ip_fallback(ip: str) -> tuple[int, str]:
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local:
            return 0, "LOCAL"
    except ValueError:
        return 0, "UNKNOWN"
    return 0, "UNKNOWN"


def enrich_ip(ip: str, conn) -> tuple[int, str]:
    now = datetime.now(timezone.utc)
    cached = conn.execute(
        "SELECT abuse_score, country, checked_at FROM ip_cache WHERE ip = ?",
        (ip,),
    ).fetchone()
    if cached is not None:
        try:
            if now - _parse_ts(cached["checked_at"]) < CACHE_TTL:
                return int(cached["abuse_score"] or 0), cached["country"] or "UNKNOWN"
        except ValueError:
            pass

    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    abuse_score, country = _local_ip_fallback(ip)

    if api_key and country != "LOCAL":
        query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
        req = urllib.request.Request(
            f"https://api.abuseipdb.com/api/v2/check?{query}",
            headers={"Key": api_key, "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                payload = json.loads(resp.read().decode("utf-8")).get("data", {})
                abuse_score = int(payload.get("abuseConfidenceScore", 0))
                country = payload.get("countryCode") or "UNKNOWN"
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            pass

    conn.execute(
        """
        INSERT OR REPLACE INTO ip_cache (ip, abuse_score, country, checked_at)
        VALUES (?, ?, ?, ?)
        """,
        (ip, abuse_score, country, now.isoformat()),
    )
    return abuse_score, country


def _cluster_by_window(rows: list[dict], window: timedelta = DEDUP_WINDOW) -> list[list[dict]]:
    if not rows:
        return []
    ordered = sorted(rows, key=lambda r: _parse_ts(r["timestamp"]))
    clusters: list[list[dict]] = [[ordered[0]]]
    anchor = _parse_ts(ordered[0]["timestamp"])
    for row in ordered[1:]:
        ts = _parse_ts(row["timestamp"])
        if ts - anchor <= window:
            clusters[-1].append(row)
        else:
            clusters.append([row])
            anchor = ts
    return clusters


def _detect_ssh_brute_force(logs: list[dict]) -> list[dict]:
    by_ip_user: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in logs:
        if (
            row["source_type"] == "ssh"
            and row["status"] == "failed"
            and row["source_ip"]
            and row["username"]
        ):
            by_ip_user[(row["source_ip"], row["username"])].append(row)

    candidates: list[dict] = []
    for (ip, username), rows in by_ip_user.items():
        for cluster in _cluster_by_window(rows):
            if len(cluster) >= 5:
                candidates.append(
                    {
                        "created_at": cluster[0]["timestamp"],
                        "rule_name": "SSH Brute Force",
                        "source_ip": ip,
                        "severity": "CRITICAL" if len(cluster) >= 10 else "HIGH",
                        "event_count": len(cluster),
                        "summary": f"{len(cluster)} failed SSH login attempts for user '{username}' from {ip}",
                        "sample_logs": [r["raw_log"] for r in cluster[:5]],
                    }
                )
    return candidates


def _detect_credential_stuffing(logs: list[dict]) -> list[dict]:
    by_ip: dict[str, list[dict]] = defaultdict(list)
    for row in logs:
        if (
            row["source_type"] == "ssh"
            and row["status"] == "failed"
            and row["source_ip"]
            and row["username"]
        ):
            by_ip[row["source_ip"]].append(row)

    candidates: list[dict] = []
    for ip, rows in by_ip.items():
        for cluster in _cluster_by_window(rows):
            distinct_users = sorted({r["username"] for r in cluster})
            if len(distinct_users) >= 4:
                candidates.append(
                    {
                        "created_at": cluster[0]["timestamp"],
                        "rule_name": "Credential Stuffing",
                        "source_ip": ip,
                        "severity": "CRITICAL" if len(distinct_users) >= 10 else "HIGH",
                        "event_count": len(cluster),
                        "summary": (
                            f"{len(cluster)} failed SSH logins across {len(distinct_users)} "
                            f"distinct usernames ({', '.join(distinct_users[:5])}) from {ip}"
                        ),
                        "sample_logs": [r["raw_log"] for r in cluster[:5]],
                    }
                )
    return candidates


def _detect_http_pattern(
    logs: list[dict],
    rule_name: str,
    pattern: re.Pattern[str],
    severity: str,
) -> list[dict]:
    matched_by_ip: dict[str, list[dict]] = defaultdict(list)
    for row in logs:
        if row["source_type"] != "nginx" or not row["source_ip"] or not row["path"]:
            continue
        raw_path = row["path"]
        decoded_path = urllib.parse.unquote(raw_path)
        if pattern.search(raw_path) or pattern.search(decoded_path):
            matched_by_ip[row["source_ip"]].append(row)

    candidates: list[dict] = []
    for ip, rows in matched_by_ip.items():
        for cluster in _cluster_by_window(rows):
            candidates.append(
                {
                    "created_at": cluster[0]["timestamp"],
                    "rule_name": rule_name,
                    "source_ip": ip,
                    "severity": severity,
                    "event_count": len(cluster),
                    "summary": f"{len(cluster)} {rule_name} request(s) detected from {ip}",
                    "sample_logs": [r["raw_log"] for r in cluster[:5]],
                }
            )
    return candidates


def _is_duplicate_alert(conn, rule_name: str, source_ip: str, created_at: str) -> bool:
    target_ts = _parse_ts(created_at)
    existing = conn.execute(
        "SELECT created_at FROM alerts WHERE rule_name = ? AND source_ip = ?",
        (rule_name, source_ip),
    ).fetchall()
    return any(abs(target_ts - _parse_ts(row["created_at"])) <= DEDUP_WINDOW for row in existing)


def run_detection(db_path: Path | str = DB_PATH) -> list[dict]:
    _load_env()
    init_db(db_path)

    with get_connection(db_path) as conn:
        logs = [
            dict(row)
            for row in conn.execute(
                "SELECT id, timestamp, source_type, source_ip, username, event_type, status, path, raw_log "
                "FROM normalized_logs ORDER BY timestamp ASC"
            ).fetchall()
        ]

        candidates: list[dict] = []
        candidates.extend(_detect_ssh_brute_force(logs))
        candidates.extend(_detect_credential_stuffing(logs))
        candidates.extend(_detect_http_pattern(logs, "SQL Injection", SQLI_RE, "CRITICAL"))
        candidates.extend(_detect_http_pattern(logs, "Directory Traversal", TRAVERSAL_RE, "HIGH"))

        candidates.sort(key=lambda a: _parse_ts(a["created_at"]))

        created_alerts: list[dict] = []
        for alert in candidates:
            if _is_duplicate_alert(conn, alert["rule_name"], alert["source_ip"], alert["created_at"]):
                continue

            abuse_score, _ = enrich_ip(alert["source_ip"], conn)
            cursor = conn.execute(
                """
                INSERT INTO alerts (
                    created_at, rule_name, source_ip, severity,
                    abuse_score, event_count, status, summary, sample_logs
                ) VALUES (?, ?, ?, ?, ?, ?, 'Open', ?, ?)
                """,
                (
                    alert["created_at"],
                    alert["rule_name"],
                    alert["source_ip"],
                    alert["severity"],
                    abuse_score,
                    alert["event_count"],
                    alert["summary"],
                    json.dumps(alert["sample_logs"]),
                ),
            )
            created_alerts.append(
                {
                    "id": cursor.lastrowid,
                    "created_at": alert["created_at"],
                    "rule_name": alert["rule_name"],
                    "source_ip": alert["source_ip"],
                    "severity": alert["severity"],
                    "abuse_score": abuse_score,
                    "event_count": alert["event_count"],
                    "status": "Open",
                    "summary": alert["summary"],
                }
            )

    return created_alerts


if __name__ == "__main__":
    alerts = run_detection()
    print(json.dumps(alerts, indent=2))

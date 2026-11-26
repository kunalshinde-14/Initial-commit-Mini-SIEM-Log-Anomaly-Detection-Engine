from pathlib import Path
import sqlite3
from typing import Iterable

DB_PATH = Path(__file__).resolve().parent / "siem.db"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS normalized_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (source_type IN ('ssh', 'nginx')),
    source_ip TEXT,
    username TEXT,
    event_type TEXT NOT NULL,
    status TEXT,
    path TEXT,
    raw_log TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    abuse_score INTEGER NOT NULL DEFAULT 0,
    event_count INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open' CHECK (status IN ('Open', 'True Positive', 'False Positive')),
    summary TEXT,
    sample_logs TEXT
);

CREATE TABLE IF NOT EXISTS ip_cache (
    ip TEXT PRIMARY KEY,
    abuse_score INTEGER,
    country TEXT,
    checked_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_logs_source_type ON normalized_logs (source_type);
CREATE INDEX IF NOT EXISTS idx_logs_source_ip ON normalized_logs (source_ip);
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON normalized_logs (timestamp);
"""


def get_connection(db_path: Path | str = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path | str = DB_PATH) -> None:
    with get_connection(db_path) as conn:
        conn.executescript(SCHEMA_SQL)


def insert_normalized_logs(
    records: Iterable[dict],
    db_path: Path | str = DB_PATH,
    clear_existing: bool = False,
) -> int:
    rows = [
        (
            r["timestamp"],
            r["source_type"],
            r.get("source_ip"),
            r.get("username"),
            r["event_type"],
            r.get("status"),
            r.get("path"),
            r["raw_log"],
        )
        for r in records
    ]
    with get_connection(db_path) as conn:
        if clear_existing:
            conn.execute("DELETE FROM normalized_logs")
        conn.executemany(
            """
            INSERT INTO normalized_logs (
                timestamp, source_type, source_ip, username,
                event_type, status, path, raw_log
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
    return len(rows)


def get_row_counts_by_source(db_path: Path | str = DB_PATH) -> dict[str, int]:
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT source_type, COUNT(*) AS cnt FROM normalized_logs GROUP BY source_type ORDER BY source_type"
        ).fetchall()
    return {row["source_type"]: row["cnt"] for row in rows}

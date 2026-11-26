from datetime import datetime
from pathlib import Path
import re

from database import DB_PATH, get_row_counts_by_source, init_db, insert_normalized_logs

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_AUTH_LOG = BASE_DIR / "sample_logs" / "auth.log"
DEFAULT_NGINX_LOG = BASE_DIR / "sample_logs" / "nginx_access.log"

AUTH_LINE_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+(?P<msg>.+)$"
)
AUTH_FAILED_RE = re.compile(
    r"^Failed\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<username>\S+)\s+from\s+(?P<ip>\S+)"
)
AUTH_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<method>\S+)\s+for\s+(?P<username>\S+)\s+from\s+(?P<ip>\S+)"
)
AUTH_INVALID_USER_RE = re.compile(
    r"^Invalid user\s+(?P<username>\S+)\s+from\s+(?P<ip>\S+)"
)

NGINX_LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>.+?)\s+HTTP/\S+"\s+(?P<status>\d{3})\s+\d+\s+"[^"]*"\s+"[^"]*"$'
)


def _parse_syslog_ts(ts_str: str, year: int | None = None) -> str:
    target_year = year or datetime.now().year
    dt = datetime.strptime(f"{target_year} {ts_str}", "%Y %b %d %H:%M:%S")
    return dt.isoformat()


def _parse_nginx_ts(ts_str: str) -> str:
    dt = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
    return dt.isoformat()


def parse_auth_line(line: str, year: int | None = None) -> dict | None:
    raw = line.rstrip("\r\n")
    if not raw.strip():
        return None

    match = AUTH_LINE_RE.match(raw)
    if not match:
        return None

    timestamp = _parse_syslog_ts(match.group("ts"), year=year)
    msg = match.group("msg")

    if m := AUTH_FAILED_RE.match(msg):
        event_type = "ssh_login"
        status = "failed"
        username = m.group("username")
        source_ip = m.group("ip")
    elif m := AUTH_ACCEPTED_RE.match(msg):
        event_type = "ssh_login"
        status = "success"
        username = m.group("username")
        source_ip = m.group("ip")
    elif m := AUTH_INVALID_USER_RE.match(msg):
        event_type = "ssh_invalid_user"
        status = "failed"
        username = m.group("username")
        source_ip = m.group("ip")
    else:
        event_type = "ssh_other"
        status = "unknown"
        username = None
        source_ip = None

    return {
        "timestamp": timestamp,
        "source_type": "ssh",
        "source_ip": source_ip,
        "username": username,
        "event_type": event_type,
        "status": status,
        "path": None,
        "raw_log": raw,
    }


def parse_nginx_line(line: str) -> dict | None:
    raw = line.rstrip("\r\n")
    if not raw.strip():
        return None

    match = NGINX_LINE_RE.match(raw)
    if not match:
        return None

    user = match.group("user")
    return {
        "timestamp": _parse_nginx_ts(match.group("ts")),
        "source_type": "nginx",
        "source_ip": match.group("ip"),
        "username": None if user == "-" else user,
        "event_type": f"http_{match.group('method').lower()}",
        "status": match.group("status"),
        "path": match.group("path"),
        "raw_log": raw,
    }


def parse_log_file(path: Path | str, parser_fn) -> list[dict]:
    records: list[dict] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            parsed = parser_fn(line)
            if parsed is not None:
                records.append(parsed)
    return records


def populate_db(
    auth_log_path: Path | str = DEFAULT_AUTH_LOG,
    nginx_log_path: Path | str = DEFAULT_NGINX_LOG,
    db_path: Path | str = DB_PATH,
    clear_existing: bool = True,
) -> dict[str, int]:
    init_db(db_path)
    records = parse_log_file(auth_log_path, parse_auth_line)
    records.extend(parse_log_file(nginx_log_path, parse_nginx_line))
    insert_normalized_logs(records, db_path=db_path, clear_existing=clear_existing)
    return get_row_counts_by_source(db_path)


if __name__ == "__main__":
    counts = populate_db()
    for source_type, count in counts.items():
        print(f"{source_type}: {count}")

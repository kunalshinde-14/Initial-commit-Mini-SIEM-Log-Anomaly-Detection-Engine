from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import json
import random
from typing import Literal

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel
import uvicorn

from database import DB_PATH, get_connection, init_db, insert_normalized_logs
from detector import run_detection
from parser import BASE_DIR, parse_auth_line, parse_nginx_line, populate_db


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db(DB_PATH)
    yield


app = FastAPI(title="Mini-SIEM API", version="1.0.0", lifespan=lifespan)


class AlertStatusUpdate(BaseModel):
    status: Literal["Open", "True Positive", "False Positive"]


def _serialize_alert(row) -> dict:
    item = dict(row)
    raw_samples = item.get("sample_logs")
    if isinstance(raw_samples, str):
        try:
            item["sample_logs"] = json.loads(raw_samples)
        except json.JSONDecodeError:
            item["sample_logs"] = [raw_samples] if raw_samples else []
    elif raw_samples is None:
        item["sample_logs"] = []
    return item


def _detect_source_type(lines: list[str], filename: str | None = None) -> str:
    if filename:
        lower = filename.lower()
        if "auth" in lower or "ssh" in lower:
            return "ssh"
        if "nginx" in lower or "access" in lower:
            return "nginx"
    for line in lines:
        if not line.strip():
            continue
        if parse_auth_line(line) is not None:
            return "ssh"
        if parse_nginx_line(line) is not None:
            return "nginx"
    return "ssh"


def _parse_lines(lines: list[str], source_type: str) -> list[dict]:
    parser_fn = parse_auth_line if source_type == "ssh" else parse_nginx_line
    records = []
    for line in lines:
        parsed = parser_fn(line)
        if parsed is not None:
            records.append(parsed)
    return records


@app.get("/", include_in_schema=False)
def serve_dashboard():
    index_path = BASE_DIR / "index.html"
    if not index_path.is_file():
        raise HTTPException(status_code=404, detail="index.html not found")
    return FileResponse(index_path)


@app.post("/ingest")
async def ingest_logs(
    request: Request,
    file: UploadFile | None = File(default=None),
    source_type: Literal["ssh", "nginx"] | None = Form(default=None),
    clear: bool = Query(default=False),
):
    init_db(DB_PATH)
    ingested_count = 0

    if file is not None:
        content = (await file.read()).decode("utf-8", errors="replace")
        lines = content.splitlines()
        detected_type = source_type or _detect_source_type(lines, file.filename)
        records = _parse_lines(lines, detected_type)
        ingested_count = insert_normalized_logs(records, db_path=DB_PATH, clear_existing=clear)
    else:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            payload = await request.json()
            records: list[dict] = []
            if "logs" in payload:
                raw_logs = payload["logs"]
                lines = raw_logs if isinstance(raw_logs, list) else str(raw_logs).splitlines()
                detected_type = payload.get("source_type") or _detect_source_type(lines)
                if detected_type not in ("ssh", "nginx"):
                    raise HTTPException(status_code=400, detail="source_type must be 'ssh' or 'nginx'")
                records.extend(_parse_lines(lines, detected_type))
            if "auth_log" in payload and payload["auth_log"]:
                records.extend(_parse_lines(str(payload["auth_log"]).splitlines(), "ssh"))
            if "nginx_log" in payload and payload["nginx_log"]:
                records.extend(_parse_lines(str(payload["nginx_log"]).splitlines(), "nginx"))
            ingested_count = insert_normalized_logs(records, db_path=DB_PATH, clear_existing=clear)
        else:
            counts = populate_db(db_path=DB_PATH, clear_existing=True)
            ingested_count = sum(counts.values())

    new_alerts = run_detection(DB_PATH)
    return {
        "ingested": ingested_count,
        "alerts_created": len(new_alerts),
        "alerts": new_alerts,
    }


def _build_simulated_burst() -> tuple[str, str, list[str]]:
    now = datetime.now(timezone.utc)
    octet = random.randint(20, 240)
    scenario = random.choice(["ssh_brute_force", "credential_stuffing", "sql_injection", "directory_traversal"])

    if scenario == "ssh_brute_force":
        ip = f"185.220.101.{octet}"
        lines = [
            f"{(now - timedelta(seconds=30 - i * 3)).strftime('%b %d %H:%M:%S')} prod-web-01 sshd[{4200 + i}]: "
            f"Failed password for root from {ip} port {51000 + i} ssh2"
            for i in range(10)
        ]
        return "SSH Brute Force", "ssh", lines

    if scenario == "credential_stuffing":
        ip = f"45.155.205.{octet}"
        users = ["admin", "deploy", "postgres", "ubuntu", "git", "oracle"]
        lines = [
            f"{(now - timedelta(seconds=24 - i * 4)).strftime('%b %d %H:%M:%S')} prod-web-01 sshd[{4300 + i}]: "
            f"Failed password for invalid user {user} from {ip} port {52000 + i} ssh2"
            for i, user in enumerate(users)
        ]
        return "Credential Stuffing", "ssh", lines

    if scenario == "sql_injection":
        ip = f"91.240.118.{octet}"
        payloads = [
            "/api/v1/users?id=1%27%20OR%201=1--",
            "/login?user=admin%27%20UNION%20SELECT%20null,password%20FROM%20users--",
        ]
        lines = [
            f'{ip} - - [{(now - timedelta(seconds=6 - i * 3)).strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
            f'"GET {path} HTTP/1.1" 403 512 "-" "sqlmap/1.7.2"'
            for i, path in enumerate(payloads)
        ]
        return "SQL Injection", "nginx", lines

    ip = f"193.142.146.{octet}"
    payloads = [
        "/static/../../../../etc/passwd",
        "/download?file=%2e%2e%2f%2e%2e%2fetc%2fshadow",
    ]
    lines = [
        f'{ip} - - [{(now - timedelta(seconds=6 - i * 3)).strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
        f'"GET {path} HTTP/1.1" 404 384 "-" "curl/8.4.0"'
        for i, path in enumerate(payloads)
    ]
    return "Directory Traversal", "nginx", lines


@app.post("/simulate")
def simulate_attack():
    init_db(DB_PATH)
    attack_label, source_type, lines = _build_simulated_burst()
    records = _parse_lines(lines, source_type)
    ingested_count = insert_normalized_logs(records, db_path=DB_PATH, clear_existing=False)
    new_alerts = run_detection(DB_PATH)
    return {
        "attack_type": attack_label,
        "ingested": ingested_count,
        "alerts_created": len(new_alerts),
        "alerts": new_alerts,
    }


@app.get("/alerts")
def get_alerts(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    rule_name: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    search: str | None = Query(default=None),
):
    init_db(DB_PATH)
    clauses: list[str] = []
    params: list[str] = []

    if status:
        clauses.append("a.status = ?")
        params.append(status)
    if severity:
        clauses.append("a.severity = ?")
        params.append(severity.upper())
    if rule_name:
        clauses.append("a.rule_name = ?")
        params.append(rule_name)
    if source_ip:
        clauses.append("a.source_ip = ?")
        params.append(source_ip)
    if search:
        like = f"%{search}%"
        clauses.append("(a.source_ip LIKE ? OR a.rule_name LIKE ? OR a.summary LIKE ?)")
        params.extend([like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"""
        SELECT
            a.id, a.created_at, a.rule_name, a.source_ip, a.severity,
            a.abuse_score, a.event_count, a.status, a.summary, a.sample_logs,
            COALESCE(c.country, 'UNKNOWN') AS country
        FROM alerts a
        LEFT JOIN ip_cache c ON a.source_ip = c.ip
        {where_sql}
        ORDER BY a.created_at DESC, a.id DESC
    """
    with get_connection(DB_PATH) as conn:
        rows = conn.execute(query, params).fetchall()
    return [_serialize_alert(row) for row in rows]


@app.patch("/alerts/{alert_id}")
def update_alert_status(alert_id: int, body: AlertStatusUpdate):
    init_db(DB_PATH)
    with get_connection(DB_PATH) as conn:
        existing = conn.execute("SELECT id FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if existing is None:
            raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
        conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (body.status, alert_id))
        updated = conn.execute(
            """
            SELECT
                a.id, a.created_at, a.rule_name, a.source_ip, a.severity,
                a.abuse_score, a.event_count, a.status, a.summary, a.sample_logs,
                COALESCE(c.country, 'UNKNOWN') AS country
            FROM alerts a
            LEFT JOIN ip_cache c ON a.source_ip = c.ip
            WHERE a.id = ?
            """,
            (alert_id,),
        ).fetchone()
    return _serialize_alert(updated)


if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=False)

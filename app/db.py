"""SQLite storage. All queries use parameters (no string formatting),
which prevents SQL injection."""

import os
import sqlite3
from typing import Optional

DB_PATH = os.environ.get("TRIAGE_DB", "triage.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    component TEXT NOT NULL,
    cvss REAL NOT NULL,
    severity TEXT NOT NULL,
    asset_criticality TEXT NOT NULL,
    internet_facing INTEGER NOT NULL,
    exploit_available INTEGER NOT NULL,
    priority REAL NOT NULL,
    source TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_findings_priority ON findings (priority DESC);
"""


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _to_dict(row: sqlite3.Row) -> dict:
    item = dict(row)
    item["internet_facing"] = bool(item["internet_facing"])
    item["exploit_available"] = bool(item["exploit_available"])
    return item


def init_db() -> None:
    with _connect() as conn:
        conn.executescript(SCHEMA)


def insert_finding(data: dict) -> dict:
    with _connect() as conn:
        cur = conn.execute(
            """INSERT INTO findings (title, component, cvss, severity,
                   asset_criticality, internet_facing, exploit_available,
                   priority, source)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                data["title"], data["component"], data["cvss"], data["severity"],
                data["asset_criticality"], int(data["internet_facing"]),
                int(data["exploit_available"]), data["priority"], data["source"],
            ),
        )
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (cur.lastrowid,)).fetchone()
    return _to_dict(row)


def list_findings(severity: Optional[str], status: Optional[str], limit: int) -> list[dict]:
    query = "SELECT * FROM findings WHERE 1=1"
    params: list = []
    if severity:
        query += " AND severity = ?"
        params.append(severity)
    if status:
        query += " AND status = ?"
        params.append(status)
    query += " ORDER BY priority DESC, created_at ASC LIMIT ?"
    params.append(limit)
    with _connect() as conn:
        rows = conn.execute(query, params).fetchall()
    return [_to_dict(r) for r in rows]


def update_status(finding_id: int, status: str) -> Optional[dict]:
    with _connect() as conn:
        cur = conn.execute("UPDATE findings SET status = ? WHERE id = ?", (status, finding_id))
        if cur.rowcount == 0:
            return None
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    return _to_dict(row)


def open_stats() -> dict:
    with _connect() as conn:
        rows = conn.execute(
            """SELECT severity, COUNT(*) AS n FROM findings
               WHERE status IN ('open', 'in_progress') GROUP BY severity"""
        ).fetchall()
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    counts.update({r["severity"]: r["n"] for r in rows})
    counts["total_open"] = sum(counts.values())
    return counts

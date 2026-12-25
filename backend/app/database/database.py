from contextlib import contextmanager
import json
import sqlite3
from pathlib import Path
from typing import Any

from app.config import DB_PATH
from app.schemas.event import SecurityEvent


@contextmanager
def connect():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str):
    existing = {
        row["name"]
        for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
    }
    if column not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db():
    with connect() as conn:
        # Security events table
        conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source TEXT NOT NULL,
            event_type TEXT NOT NULL,
            host TEXT NOT NULL,
            username TEXT,
            src_ip TEXT,
            message TEXT NOT NULL,
            raw TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """)

        # Security alerts table
        conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT NOT NULL UNIQUE,
            rule_id TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            username TEXT,
            source_ip TEXT,
            time_window_minutes INTEGER,
            failed_attempts INTEGER,
            explanation TEXT NOT NULL,
            confidence REAL,
            event_ids TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """)

        # Safe additive migrations for AI/SOC enrichment fields
        _ensure_column(conn, "alerts", "host", "TEXT")
        _ensure_column(conn, "alerts", "mitre_tactic", "TEXT")
        _ensure_column(conn, "alerts", "mitre_technique", "TEXT")
        _ensure_column(conn, "alerts", "risk_score", "INTEGER DEFAULT 50")
        _ensure_column(conn, "alerts", "analyst_notes", "TEXT")
        _ensure_column(conn, "alerts", "updated_at", "TEXT")

        # AI SOC Investigations table
        conn.execute("""
        CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL UNIQUE,
            engine_mode TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            executive_summary TEXT NOT NULL,
            attack_chain TEXT NOT NULL,
            cited_event_ids TEXT NOT NULL,
            mitre_mappings TEXT NOT NULL,
            rag_citations TEXT NOT NULL,
            containment_actions TEXT NOT NULL,
            approval_status TEXT NOT NULL DEFAULT 'pending_approval',
            approved_by TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
        )
        """)

        # Database indexes
        conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_events_timestamp
        ON events(timestamp)
        """)
        conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_events_type
        ON events(event_type)
        """)
        conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_events_src_ip
        ON events(src_ip)
        """)
        conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_alerts_created_at
        ON alerts(created_at)
        """)
        conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_alerts_severity
        ON alerts(severity)
        """)


def insert_events(events: list[SecurityEvent]) -> int:
    rows = []

    for event in events:
        data = event.model_dump(mode="json")
        rows.append((
            data["timestamp"],
            data["source"],
            data["event_type"],
            data["host"],
            data.get("username"),
            str(data["src_ip"]) if data.get("src_ip") else None,
            data["message"],
            data.get("raw")
        ))

    with connect() as conn:
        conn.executemany("""
            INSERT INTO events
            (timestamp, source, event_type, host, username, src_ip, message, raw)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, rows)

    return len(rows)


def list_events(
    limit: int = 100,
    source: str | None = None,
    event_type: str | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    query = "SELECT * FROM events WHERE 1=1"
    params: list[Any] = []

    if source:
        query += " AND source = ?"
        params.append(source)
    if event_type:
        query += " AND event_type = ?"
        params.append(event_type)
    if search:
        query += " AND (message LIKE ? OR username LIKE ? OR src_ip LIKE ? OR host LIKE ? OR event_type LIKE ?)"
        term = f"%{search}%"
        params.extend([term, term, term, term, term])

    query += " ORDER BY timestamp DESC, id DESC LIMIT ?"
    params.append(limit)

    with connect() as conn:
        rows = conn.execute(query, params).fetchall()

    return [dict(row) for row in rows]


def get_events_by_ids(event_ids: list[int]) -> list[dict[str, Any]]:
    if not event_ids:
        return []
    placeholders = ",".join("?" for _ in event_ids)
    with connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY timestamp ASC",
            event_ids,
        ).fetchall()
    return [dict(row) for row in rows]


def get_related_events(
    username: str | None = None,
    source_ip: str | None = None,
    host: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    clauses = []
    params: list[Any] = []
    if username:
        clauses.append("username = ?")
        params.append(username)
    if source_ip:
        clauses.append("src_ip = ?")
        params.append(source_ip)
    if host:
        clauses.append("host = ?")
        params.append(host)

    if not clauses:
        return list_events(limit=limit)

    where_sql = " OR ".join(clauses)
    params.append(limit)
    with connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM events WHERE {where_sql} ORDER BY timestamp DESC LIMIT ?",
            params,
        ).fetchall()
    return [dict(row) for row in rows]


def get_alert_by_id(alert_id: int) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM alerts WHERE id = ?",
            (alert_id,),
        ).fetchone()
    if not row:
        return None
    alert = dict(row)
    alert["event_ids"] = json.loads(alert["event_ids"])
    return alert


def update_alert_case(
    alert_id: int,
    status: str | None = None,
    analyst_notes: str | None = None,
) -> dict[str, Any] | None:
    updates = ["updated_at = CURRENT_TIMESTAMP"]
    params: list[Any] = []

    if status is not None:
        updates.append("status = ?")
        params.append(status)
    if analyst_notes is not None:
        updates.append("analyst_notes = ?")
        params.append(analyst_notes)

    params.append(alert_id)
    with connect() as conn:
        conn.execute(
            f"UPDATE alerts SET {', '.join(updates)} WHERE id = ?",
            params,
        )
    return get_alert_by_id(alert_id)


def save_investigation(record: dict[str, Any]) -> dict[str, Any]:
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO investigations (
                alert_id, engine_mode, risk_score, verdict,
                executive_summary, attack_chain, cited_event_ids,
                mitre_mappings, rag_citations, containment_actions,
                approval_status, approved_by, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(alert_id) DO UPDATE SET
                engine_mode = excluded.engine_mode,
                risk_score = excluded.risk_score,
                verdict = excluded.verdict,
                executive_summary = excluded.executive_summary,
                attack_chain = excluded.attack_chain,
                cited_event_ids = excluded.cited_event_ids,
                mitre_mappings = excluded.mitre_mappings,
                rag_citations = excluded.rag_citations,
                containment_actions = excluded.containment_actions,
                approval_status = excluded.approval_status,
                updated_at = CURRENT_TIMESTAMP
            """,
            (
                record["alert_id"],
                record["engine_mode"],
                record["risk_score"],
                record["verdict"],
                record["executive_summary"],
                json.dumps(record["attack_chain"]),
                json.dumps(record["cited_event_ids"]),
                json.dumps(record["mitre_mappings"]),
                json.dumps(record["rag_citations"]),
                json.dumps(record["containment_actions"]),
                record.get("approval_status", "pending_approval"),
                record.get("approved_by"),
            ),
        )
    return get_investigation_by_alert(record["alert_id"])


def _deserialize_investigation(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    for field in (
        "attack_chain",
        "cited_event_ids",
        "mitre_mappings",
        "rag_citations",
        "containment_actions",
    ):
        data[field] = json.loads(data[field])
    return data


def get_investigation_by_alert(alert_id: int) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM investigations WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()
    return _deserialize_investigation(row) if row else None


def list_investigations(limit: int = 50) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM investigations ORDER BY updated_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [_deserialize_investigation(row) for row in rows]


def update_investigation_approval(
    alert_id: int,
    approval_status: str,
    approved_by: str = "SOC Analyst",
) -> dict[str, Any] | None:
    with connect() as conn:
        conn.execute(
            """
            UPDATE investigations
            SET approval_status = ?, approved_by = ?, updated_at = CURRENT_TIMESTAMP
            WHERE alert_id = ?
            """,
            (approval_status, approved_by, alert_id),
        )
    return get_investigation_by_alert(alert_id)

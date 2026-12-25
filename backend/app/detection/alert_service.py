import hashlib
import json

from app.database.database import connect, list_events
from app.detection.engine import (
    detect_brute_force,
    detect_invalid_user_enumeration,
    detect_multiple_usernames,
    detect_success_after_failures,
    detect_sudo_privilege_abuse,
    detect_suspicious_process_creation,
)


def create_fingerprint(alert: dict) -> str:
    event_ids = sorted(alert["event_ids"])
    raw_fingerprint = (
        f'{alert["rule_id"]}:'
        f'{alert.get("username")}:'
        f'{alert.get("source_ip")}:'
        f'{alert.get("host")}:'
        f'{",".join(map(str, event_ids))}'
    )
    return hashlib.sha256(raw_fingerprint.encode("utf-8")).hexdigest()


def save_alert(alert: dict) -> bool:
    fingerprint = create_fingerprint(alert)

    with connect() as conn:
        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO alerts (
                fingerprint,
                rule_id,
                rule_name,
                severity,
                username,
                source_ip,
                host,
                mitre_tactic,
                mitre_technique,
                risk_score,
                time_window_minutes,
                failed_attempts,
                explanation,
                confidence,
                event_ids
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                fingerprint,
                alert["rule_id"],
                alert["rule_name"],
                alert["severity"],
                alert.get("username"),
                alert.get("source_ip"),
                alert.get("host"),
                alert.get("mitre_tactic"),
                alert.get("mitre_technique"),
                alert.get("risk_score", 50),
                alert.get("time_window_minutes"),
                alert.get("failed_attempts"),
                alert["explanation"],
                alert.get("confidence"),
                json.dumps(alert["event_ids"]),
            ),
        )
        return cursor.rowcount == 1


def run_detection():
    events = list_events(limit=2000)

    alerts = (
        detect_brute_force(events)
        + detect_multiple_usernames(events)
        + detect_success_after_failures(events)
        + detect_sudo_privilege_abuse(events)
        + detect_suspicious_process_creation(events)
        + detect_invalid_user_enumeration(events)
    )

    saved_count = 0
    duplicate_count = 0

    for alert in alerts:
        if save_alert(alert):
            saved_count += 1
        else:
            duplicate_count += 1

    return {
        "events_analyzed": len(events),
        "alerts_detected": len(alerts),
        "alerts_saved": saved_count,
        "duplicates_skipped": duplicate_count,
    }


def list_alerts(limit: int = 100, severity: str | None = None, status: str | None = None):
    query = "SELECT * FROM alerts WHERE 1=1"
    params = []
    if severity:
        query += " AND UPPER(severity) = UPPER(?)"
        params.append(severity)
    if status:
        query += " AND LOWER(status) = LOWER(?)"
        params.append(status)

    query += " ORDER BY created_at DESC, id DESC LIMIT ?"
    params.append(limit)

    with connect() as conn:
        rows = conn.execute(query, params).fetchall()

    results = []
    for row in rows:
        alert = dict(row)
        alert["event_ids"] = json.loads(alert["event_ids"])
        results.append(alert)

    return results

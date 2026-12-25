import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from app.detection.rules import get_rule


SUSPICIOUS_SUDO_PATTERNS = re.compile(
    r"(/etc/shadow|/etc/passwd|visudo|usermod|useradd|chmod\s+\+s|nc\s+-e|"
    r"bash\s+-i|python.*-c|curl.*\|\s*(?:ba)?sh|wget.*\|\s*(?:ba)?sh|nmap|tcpdump)",
    re.IGNORECASE,
)

SUSPICIOUS_PROCESS_PATTERNS = re.compile(
    r"(powershell.*(?:-enc|-encodedcommand|iex|downloadstring|bypass)|"
    r"certutil.*-urlcache|rundll32|regsvr32|mshta|bitsadmin|mimikatz|"
    r"net\s+user\s+/add|net\s+localgroup\s+administrators|vssadmin\s+delete\s+shadows|"
    r"bash\s+-i\s+>&\s+/dev/tcp)",
    re.IGNORECASE,
)

FAILED_LOGIN_TYPES = {"linux.ssh_login_failed", "windows.logon_failed"}
SUCCESS_LOGIN_TYPES = {"linux.ssh_login_success", "windows.logon_success"}


def parse_timestamp(value):
    if isinstance(value, datetime):
        timestamp = value
    else:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)


def _base_alert(rule_id: str, rule: dict) -> dict:
    return {
        "rule_id": rule_id,
        "rule_name": rule["name"],
        "severity": rule["severity"],
        "confidence": rule["confidence"],
        "risk_score": rule["risk_score"],
        "mitre_tactic": rule["mitre_tactic"],
        "mitre_technique": rule["mitre_technique"],
        "time_window_minutes": rule["window_minutes"],
    }


def detect_brute_force(events):
    """DET-001: Repeated failed login attempts for one username from one IP."""
    rule = get_rule("DET-001")
    threshold = rule["threshold"]
    window = timedelta(minutes=rule["window_minutes"])

    grouped_events = defaultdict(list)

    for event in events:
        if event.get("event_type") not in FAILED_LOGIN_TYPES:
            continue

        username = event.get("username")
        source_ip = event.get("src_ip")
        if not username or not source_ip:
            continue

        timestamp = parse_timestamp(event["timestamp"])
        grouped_events[(username, source_ip)].append({
            "id": event["id"],
            "host": event.get("host"),
            "timestamp": timestamp,
        })

    alerts = []
    for (username, source_ip), records in grouped_events.items():
        records.sort(key=lambda x: x["timestamp"])
        for index, current in enumerate(records):
            matching_events = [
                record for record in records[index:]
                if record["timestamp"] <= current["timestamp"] + window
            ]
            if len(matching_events) >= threshold:
                alerts.append({
                    **_base_alert("DET-001", rule),
                    "username": username,
                    "source_ip": source_ip,
                    "host": matching_events[-1].get("host"),
                    "failed_attempts": len(matching_events),
                    "event_ids": [record["id"] for record in matching_events],
                    "explanation": (
                        f"{len(matching_events)} failed login attempts "
                        f"for {username} from {source_ip} within {rule['window_minutes']}m."
                    ),
                })
                break
    return alerts


def detect_multiple_usernames(events):
    """DET-002: One source IP targeting multiple usernames within five minutes."""
    rule = get_rule("DET-002")
    threshold = rule["threshold"]
    window = timedelta(minutes=rule["window_minutes"])

    grouped_events = defaultdict(list)

    for event in events:
        if event.get("event_type") not in FAILED_LOGIN_TYPES:
            continue

        username = event.get("username")
        source_ip = event.get("src_ip")
        if not username or not source_ip:
            continue

        timestamp = parse_timestamp(event["timestamp"])
        grouped_events[source_ip].append({
            "id": event["id"],
            "host": event.get("host"),
            "username": username,
            "timestamp": timestamp,
        })

    alerts = []
    for source_ip, records in grouped_events.items():
        records.sort(key=lambda x: x["timestamp"])
        for index, current in enumerate(records):
            matching_events = [
                record for record in records[index:]
                if record["timestamp"] <= current["timestamp"] + window
            ]
            unique_usernames = {record["username"] for record in matching_events}
            if len(unique_usernames) >= threshold:
                alerts.append({
                    **_base_alert("DET-002", rule),
                    "source_ip": source_ip,
                    "host": matching_events[-1].get("host"),
                    "targeted_usernames": sorted(unique_usernames),
                    "unique_usernames": len(unique_usernames),
                    "failed_attempts": len(matching_events),
                    "event_ids": [record["id"] for record in matching_events],
                    "explanation": (
                        f"Source IP {source_ip} targeted {len(unique_usernames)} "
                        f"usernames ({', '.join(sorted(unique_usernames)[:5])}) "
                        f"within {rule['window_minutes']} minutes."
                    ),
                })
                break
    return alerts


def detect_success_after_failures(events):
    """DET-003: Successful login after repeated failed attempts."""
    rule = get_rule("DET-003")
    threshold = rule["threshold"]
    window = timedelta(minutes=rule["window_minutes"])

    grouped_events = defaultdict(list)

    for event in events:
        event_type = event.get("event_type")
        if event_type not in (FAILED_LOGIN_TYPES | SUCCESS_LOGIN_TYPES):
            continue

        username = event.get("username")
        source_ip = event.get("src_ip")
        if not username or not source_ip:
            continue

        timestamp = parse_timestamp(event["timestamp"])
        grouped_events[(username, source_ip)].append({
            "id": event["id"],
            "host": event.get("host"),
            "event_type": event_type,
            "timestamp": timestamp,
        })

    alerts = []
    for (username, source_ip), records in grouped_events.items():
        records.sort(key=lambda x: x["timestamp"])
        for index, current in enumerate(records):
            if current["event_type"] not in SUCCESS_LOGIN_TYPES:
                continue

            previous_events = [
                record for record in records[:index]
                if record["event_type"] in FAILED_LOGIN_TYPES
                and current["timestamp"] - window <= record["timestamp"] < current["timestamp"]
            ]
            if len(previous_events) >= threshold:
                relevant_events = previous_events + [current]
                alerts.append({
                    **_base_alert("DET-003", rule),
                    "username": username,
                    "source_ip": source_ip,
                    "host": current.get("host"),
                    "failed_attempts": len(previous_events),
                    "event_ids": [record["id"] for record in relevant_events],
                    "explanation": (
                        f"Successful login for {username} from {source_ip} "
                        f"occurred after {len(previous_events)} failed attempts."
                    ),
                })
                break
    return alerts


def detect_sudo_privilege_abuse(events):
    """DET-004: High-risk sudo commands or privileged action burst."""
    rule = get_rule("DET-004")
    threshold = rule["threshold"]
    window = timedelta(minutes=rule["window_minutes"])

    grouped = defaultdict(list)
    alerts = []

    for event in events:
        event_type = event.get("event_type")
        if event_type not in ("linux.sudo_command", "windows.special_privileges_assigned"):
            continue

        msg = f"{event.get('message', '')} {event.get('raw', '')}"
        username = event.get("username") or "unknown"
        host = event.get("host") or "unknown"
        timestamp = parse_timestamp(event["timestamp"])

        if SUSPICIOUS_SUDO_PATTERNS.search(msg):
            alerts.append({
                **_base_alert("DET-004", rule),
                "username": username,
                "source_ip": event.get("src_ip"),
                "host": host,
                "failed_attempts": 1,
                "event_ids": [event["id"]],
                "explanation": (
                    f"High-risk privileged command executed by {username} on {host}: "
                    f"{event.get('message', '')[:160]}"
                ),
            })

        grouped[(username, host)].append({
            "id": event["id"],
            "timestamp": timestamp,
            "src_ip": event.get("src_ip"),
        })

    for (username, host), records in grouped.items():
        records.sort(key=lambda x: x["timestamp"])
        for index, current in enumerate(records):
            matching = [
                r for r in records[index:]
                if r["timestamp"] <= current["timestamp"] + window
            ]
            if len(matching) >= threshold:
                alerts.append({
                    **_base_alert("DET-004", rule),
                    "username": username,
                    "source_ip": matching[-1].get("src_ip"),
                    "host": host,
                    "failed_attempts": len(matching),
                    "event_ids": [r["id"] for r in matching],
                    "explanation": (
                        f"Burst of {len(matching)} privileged actions by {username} "
                        f"on {host} within {rule['window_minutes']} minutes."
                    ),
                })
                break

    return alerts


def detect_suspicious_process_creation(events):
    """DET-005: Suspicious Windows/Linux LOLBin or encoded payload execution."""
    rule = get_rule("DET-005")
    alerts = []

    for event in events:
        if event.get("event_type") not in ("windows.process_created", "linux.process_created"):
            continue

        combined = f"{event.get('message', '')} {event.get('raw', '')}"
        match = SUSPICIOUS_PROCESS_PATTERNS.search(combined)
        if not match:
            continue

        alerts.append({
            **_base_alert("DET-005", rule),
            "username": event.get("username"),
            "source_ip": event.get("src_ip"),
            "host": event.get("host"),
            "failed_attempts": 1,
            "event_ids": [event["id"]],
            "explanation": (
                f"Suspicious process/LOLBin indicator '{match.group(0)}' detected "
                f"on {event.get('host')} (user: {event.get('username') or 'unknown'})."
            ),
        })

    return alerts


def detect_invalid_user_enumeration(events):
    """DET-006: Rapid SSH invalid-user probing from one source IP."""
    rule = get_rule("DET-006")
    threshold = rule["threshold"]
    window = timedelta(minutes=rule["window_minutes"])

    grouped = defaultdict(list)
    for event in events:
        if event.get("event_type") != "linux.ssh_invalid_user":
            continue
        source_ip = event.get("src_ip")
        if not source_ip:
            continue
        grouped[source_ip].append({
            "id": event["id"],
            "host": event.get("host"),
            "username": event.get("username") or "unknown",
            "timestamp": parse_timestamp(event["timestamp"]),
        })

    alerts = []
    for source_ip, records in grouped.items():
        records.sort(key=lambda x: x["timestamp"])
        for index, current in enumerate(records):
            matching = [
                r for r in records[index:]
                if r["timestamp"] <= current["timestamp"] + window
            ]
            if len(matching) >= threshold:
                alerts.append({
                    **_base_alert("DET-006", rule),
                    "source_ip": source_ip,
                    "host": matching[-1].get("host"),
                    "failed_attempts": len(matching),
                    "event_ids": [r["id"] for r in matching],
                    "explanation": (
                        f"Invalid user SSH enumeration from {source_ip}: "
                        f"{len(matching)} probes within {rule['window_minutes']}m."
                    ),
                })
                break
    return alerts

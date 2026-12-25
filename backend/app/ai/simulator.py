from datetime import datetime, timedelta, timezone
from typing import Any

from app.database.database import insert_events
from app.detection.alert_service import run_detection
from app.schemas.event import SecurityEvent


SCENARIOS: dict[str, dict[str, Any]] = {
    "ssh_brute_compromise": {
        "name": "SSH Brute Force -> Compromise + Sudo Escalation",
        "description": "Simulates 6 failed SSH logins from 185.220.101.42 followed by successful compromise and /etc/shadow access.",
        "mitre": ["T1110.001", "T1078", "T1548.003"],
    },
    "password_spray": {
        "name": "Multi-User Password Spraying & Enumeration",
        "description": "Simulates an attacker spraying 6 distinct accounts and probing invalid users from 45.155.205.91.",
        "mitre": ["T1110.003", "T1589.002"],
    },
    "windows_lolbin": {
        "name": "Windows Encoded PowerShell & Shadow Copy Deletion",
        "description": "Simulates endpoint compromise with encoded PowerShell staging and vssadmin ransomware prep.",
        "mitre": ["T1059", "T1490"],
    },
    "normal_baseline": {
        "name": "Normal Corporate Baseline Telemetry",
        "description": "Injects benign SSH key logins and routine Windows/Linux activity to establish a baseline.",
        "mitre": [],
    },
}


def run_simulation(scenario_id: str, auto_detect: bool = True) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    events: list[SecurityEvent] = []

    if scenario_id == "ssh_brute_compromise":
        attacker_ip = "185.220.101.42"
        for i in range(6):
            events.append(SecurityEvent(
                timestamp=now - timedelta(minutes=8) + timedelta(seconds=i * 25),
                source="linux",
                event_type="linux.ssh_login_failed",
                host="prod-bastion-01",
                username="deploy",
                src_ip=attacker_ip,
                message=f"Failed password for deploy from {attacker_ip} port {51000 + i} ssh2",
                raw=f"sshd[401{i}]: Failed password for deploy from {attacker_ip} port {51000 + i} ssh2",
            ))
        events.append(SecurityEvent(
            timestamp=now - timedelta(minutes=4),
            source="linux",
            event_type="linux.ssh_login_success",
            host="prod-bastion-01",
            username="deploy",
            src_ip=attacker_ip,
            message=f"Accepted password for deploy from {attacker_ip} port 51099 ssh2",
            raw=f"sshd[4025]: Accepted password for deploy from {attacker_ip} port 51099 ssh2",
        ))
        events.append(SecurityEvent(
            timestamp=now - timedelta(minutes=3),
            source="linux",
            event_type="linux.sudo_command",
            host="prod-bastion-01",
            username="deploy",
            src_ip=attacker_ip,
            message="sudo: deploy : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/cat /etc/shadow",
            raw="sudo: deploy : COMMAND=/bin/cat /etc/shadow",
        ))

    elif scenario_id == "password_spray":
        attacker_ip = "45.155.205.91"
        users = ["admin", "ops", "jenkins", "postgres", "backup", "secops"]
        for i, user in enumerate(users):
            events.append(SecurityEvent(
                timestamp=now - timedelta(minutes=4) + timedelta(seconds=i * 20),
                source="linux",
                event_type="linux.ssh_login_failed",
                host="auth-gw-02",
                username=user,
                src_ip=attacker_ip,
                message=f"Failed password for {user} from {attacker_ip} port {44200 + i} ssh2",
                raw=f"sshd[88{i}]: Failed password for {user} from {attacker_ip}",
            ))
        for j in range(4):
            events.append(SecurityEvent(
                timestamp=now - timedelta(minutes=2) + timedelta(seconds=j * 15),
                source="linux",
                event_type="linux.ssh_invalid_user",
                host="auth-gw-02",
                username=f"oracle{j}",
                src_ip=attacker_ip,
                message=f"Invalid user oracle{j} from {attacker_ip} port {44300 + j}",
                raw=f"sshd[89{j}]: Invalid user oracle{j} from {attacker_ip}",
            ))

    elif scenario_id == "windows_lolbin":
        events.extend([
            SecurityEvent(
                timestamp=now - timedelta(minutes=6),
                source="windows",
                event_type="windows.logon_success",
                host="WIN-FINANCE-04",
                username="j.silva",
                src_ip="10.24.8.15",
                message="Successful interactive logon for j.silva on WIN-FINANCE-04",
                raw="EventID=4624 Account=j.silva LogonType=10",
            ),
            SecurityEvent(
                timestamp=now - timedelta(minutes=5),
                source="windows",
                event_type="windows.process_created",
                host="WIN-FINANCE-04",
                username="j.silva",
                src_ip="10.24.8.15",
                message="Process created: powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
                raw="EventID=4688 NewProcessName=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            ),
            SecurityEvent(
                timestamp=now - timedelta(minutes=4),
                source="windows",
                event_type="windows.process_created",
                host="WIN-FINANCE-04",
                username="j.silva",
                src_ip="10.24.8.15",
                message="Process created: vssadmin delete shadows /all /quiet",
                raw="EventID=4688 NewProcessName=C:\\Windows\\System32\\vssadmin.exe",
            ),
        ])

    elif scenario_id == "normal_baseline":
        corp_ips = ["10.10.1.12", "10.10.1.25", "10.10.2.8"]
        corp_users = ["alice", "bob", "charlie"]
        for i in range(6):
            events.append(SecurityEvent(
                timestamp=now - timedelta(minutes=15 - i * 2),
                source="linux" if i % 2 == 0 else "windows",
                event_type="linux.ssh_login_success" if i % 2 == 0 else "windows.logon_success",
                host="app-srv-01" if i % 2 == 0 else "WIN-DEV-02",
                username=corp_users[i % len(corp_users)],
                src_ip=corp_ips[i % len(corp_ips)],
                message=f"Routine authenticated session for {corp_users[i % len(corp_users)]}",
                raw="Routine authorized session",
            ))
    else:
        raise ValueError(f"Unknown scenario_id: {scenario_id}")

    inserted = insert_events(events)
    detection_summary = run_detection() if auto_detect else None

    return {
        "scenario": scenario_id,
        "events_injected": inserted,
        "detection": detection_summary,
    }

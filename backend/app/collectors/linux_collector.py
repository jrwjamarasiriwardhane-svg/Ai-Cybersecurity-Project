\"\"\"Parse a copied Linux auth.log into SentinelAI's common event schema.

Usage:
  python -m app.collectors.linux_collector /var/log/auth.log --host kali-lab

The parser is intentionally read-only. It does not modify system logs.
\"\"\"
import argparse
import json
import re
import socket
import urllib.request
from datetime import datetime, timezone

FAILED = re.compile(
    r"sshd.*Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
)
ACCEPTED = re.compile(
    r"sshd.*Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
)
INVALID = re.compile(r"sshd.*Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
SUDO = re.compile(r"sudo:.*\b(?P<user>[^ ]+) : .*COMMAND=(?P<command>.*)")

def parse_line(line: str, host: str):
    patterns = [
        (FAILED, "linux.ssh_login_failed"),
        (ACCEPTED, "linux.ssh_login_success"),
        (INVALID, "linux.ssh_invalid_user"),
    ]
    for pattern, event_type in patterns:
        match = pattern.search(line)
        if match:
            values = match.groupdict()
            return {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source": "linux",
                "event_type": event_type,
                "host": host,
                "username": values.get("user"),
                "src_ip": values.get("ip"),
                "message": line.strip()[:4000],
                "raw": line.rstrip()[:8000],
            }

    match = SUDO.search(line)
    if match:
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "linux",
            "event_type": "linux.sudo_command",
            "host": host,
            "username": match.group("user"),
            "src_ip": None,
            "message": line.strip()[:4000],
            "raw": line.rstrip()[:8000],
        }
    return None

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("logfile")
    parser.add_argument("--host", default=socket.gethostname())
    parser.add_argument("--api", default="http://127.0.0.1:8000/api/v1/events")
    parser.add_argument("--api-key", default="change-this-local-lab-key")
    args = parser.parse_args()

    events = []
    with open(args.logfile, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            event = parse_line(line, args.host)
            if event:
                events.append(event)

    if not events:
        print("No supported SSH or sudo events found.")
        return

    payload = json.dumps({"events": events}).encode("utf-8")
    request = urllib.request.Request(
        args.api, data=payload, method="POST",
        headers={"Content-Type": "application/json", "X-API-Key": args.api_key}
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        print(response.status, response.read().decode("utf-8"))

if __name__ == "__main__":
    main()

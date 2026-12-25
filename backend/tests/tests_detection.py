
from datetime import datetime, timedelta, timezone

from app.detection.engine import detect_brute_force
from app.detection.engine import detect_multiple_usernames
from app.detection.engine import detect_success_after_failures

def create_events(count):
    events = []

    start = datetime(2026, 12, 23, 8, 0, tzinfo=timezone.utc)

    for i in range(count):
        events.append({
            "id": i + 1,
            "timestamp": (
                start + timedelta(seconds=i * 30)
            ).isoformat(),
            "source": "linux",
            "event_type": "linux.ssh_login_failed",
            "host": "kali-lab",
            "username": "admin",
            "src_ip": "192.168.56.10",
            "message": "Failed SSH login"
        })

    return events


# Test 1: Four failures should not trigger an alert
result_4 = detect_brute_force(create_events(4))
assert len(result_4) == 0

# Test 2: Five failures should trigger an alert
result_5 = detect_brute_force(create_events(5))
assert len(result_5) == 1

print("TEST 1 PASSED: Four failures = No alert")
print("TEST 2 PASSED: Five failures = Alert generated")

print("\nGenerated Alert:")
print(result_5[0])

def create_multi_username_events(count):
    events = []

    usernames = ["admin", "root", "user1", "test", "guest"]

    for i in range(count):
        events.append({
            "id": i + 1,
            "timestamp": f"2026-12-23T09:{10 + i:02d}:00Z",
            "event_type": "linux.ssh_login_failed",
            "username": usernames[i % len(usernames)],
            "src_ip": "192.168.56.20"
        })

    return events


# TEST 3: Four unique usernames = No alert
events = create_multi_username_events(4)
alerts = detect_multiple_usernames(events)

assert len(alerts) == 0
print("TEST 3 PASSED: Four usernames = No alert")


# TEST 4: Five unique usernames = Alert
events = create_multi_username_events(5)
alerts = detect_multiple_usernames(events)

assert len(alerts) == 1
assert alerts[0]["rule_id"] == "DET-002"
assert alerts[0]["unique_usernames"] == 5

print("TEST 4 PASSED: Five usernames = DET-002 alert")

print("\nGenerated DET-002 Alert:")
print(alerts[0])


def create_success_after_failures_events(success=True):
    events = []

    base_time = datetime(2026, 12, 23, 9, 0, tzinfo=timezone.utc)

    for i in range(5):
        events.append({
            "id": i + 1,
            "timestamp": (
                base_time + timedelta(seconds=i * 30)
            ).isoformat(),
            "event_type": "linux.ssh_login_failed",
            "username": "admin",
            "src_ip": "192.168.56.30"
        })

    if success:
        events.append({
            "id": 6,
            "timestamp": (
                base_time + timedelta(minutes=3)
            ).isoformat(),
            "event_type": "linux.ssh_login_success",
            "username": "admin",
            "src_ip": "192.168.56.30"
        })

    return events


# TEST 5: Five failures followed by success = Alert
events = create_success_after_failures_events(True)
alerts = detect_success_after_failures(events)

assert len(alerts) == 1
assert alerts[0]["rule_id"] == "DET-003"

print("TEST 5 PASSED: Five failures followed by success = Alert")


# TEST 6: Five failures without success = No alert
events = create_success_after_failures_events(False)
alerts = detect_success_after_failures(events)

assert len(alerts) == 0

print("TEST 6 PASSED: No successful login = No DET-003 alert")

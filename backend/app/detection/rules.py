DETECTION_RULES = {
    "DET-001": {
        "name": "Repeated Failed Login Detection",
        "description": "Detect repeated failed login attempts against a single account from one IP",
        "threshold": 5,
        "window_minutes": 5,
        "severity": "HIGH",
        "confidence": 0.90,
        "risk_score": 78,
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.001 - Brute Force: Password Guessing",
    },
    "DET-002": {
        "name": "Multiple Username Targeting Detection",
        "description": "Detect password spraying across multiple usernames from a single source IP",
        "threshold": 5,
        "window_minutes": 5,
        "severity": "HIGH",
        "confidence": 0.85,
        "risk_score": 82,
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.003 - Brute Force: Password Spraying",
    },
    "DET-003": {
        "name": "Successful Login After Repeated Failures",
        "description": "Detect successful authentication following repeated failed attempts (potential compromise)",
        "threshold": 5,
        "window_minutes": 10,
        "severity": "CRITICAL",
        "confidence": 0.92,
        "risk_score": 95,
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078 - Valid Accounts",
    },
    "DET-004": {
        "name": "Privileged Sudo & Escalation Activity",
        "description": "Detect high-risk sudo commands or bursts of privileged execution",
        "threshold": 3,
        "window_minutes": 10,
        "severity": "HIGH",
        "confidence": 0.86,
        "risk_score": 85,
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique": "T1548.003 - Abuse Elevation Control Mechanism: Sudo",
    },
    "DET-005": {
        "name": "Suspicious Process & LOLBin Execution",
        "description": "Detect suspicious Windows/Linux living-off-the-land binary or encoded command execution",
        "threshold": 1,
        "window_minutes": 15,
        "severity": "CRITICAL",
        "confidence": 0.88,
        "risk_score": 90,
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059 - Command and Scripting Interpreter",
    },
    "DET-006": {
        "name": "Invalid User Enumeration Burst",
        "description": "Detect rapid SSH invalid user probing from a single source IP",
        "threshold": 4,
        "window_minutes": 5,
        "severity": "MEDIUM",
        "confidence": 0.82,
        "risk_score": 65,
        "mitre_tactic": "Reconnaissance",
        "mitre_technique": "T1589.002 - Gather Victim Identity Information",
    },
}


def get_rule(rule_id: str):
    return DETECTION_RULES.get(rule_id)


def list_rules():
    return [
        {"rule_id": rule_id, **details}
        for rule_id, details in DETECTION_RULES.items()
    ]

# Planned detection rules

Phase 2 candidates:
- Multiple failed logons for one account within a short window.
- Multiple usernames targeted from one source IP.
- Successful login shortly after repeated failures.
- Privileged account activity outside a learned baseline.
- Unusual process creation patterns.

Detection output should include rule ID, severity, time window, event IDs, explanation, and confidence. Avoid treating a single failed login as proof of compromise.

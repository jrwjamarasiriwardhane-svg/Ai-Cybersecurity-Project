import json
import re
import urllib.request
from typing import Any

from app.ai.anomaly_detector import analyze_behavioral_anomalies
from app.ai.rag_knowledge import rag_store
from app.config import LLM_API_KEY, LLM_BASE_URL, LLM_MODEL
from app.database.database import (
    get_alert_by_id,
    get_events_by_ids,
    get_related_events,
    list_events,
    save_investigation,
)
from app.detection.alert_service import list_alerts


def _build_containment_actions(alert: dict[str, Any], cited_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    actions = []
    src_ip = alert.get("source_ip")
    username = alert.get("username")
    host = alert.get("host") or (cited_events[-1].get("host") if cited_events else None)
    rule_id = alert.get("rule_id")

    if src_ip:
        actions.append({
            "action_id": "ACT-BLOCK-IP",
            "title": f"Block offending source IP {src_ip} at perimeter/host firewall",
            "target": src_ip,
            "risk_impact": "Low operational impact if external; verify VPN/jump-host status first",
            "command_preview": f"ufw deny from {src_ip} to any",
            "requires_human_approval": True,
        })

    if rule_id in ("DET-003", "DET-004") and username:
        actions.append({
            "action_id": "ACT-ROTATE-CREDS",
            "title": f"Revoke active sessions & rotate credentials for '{username}'",
            "target": username,
            "risk_impact": "Terminates active user sessions immediately",
            "command_preview": f"pkill -KILL -u {username} && passwd -l {username}",
            "requires_human_approval": True,
        })

    if rule_id in ("DET-004", "DET-005") and host:
        actions.append({
            "action_id": "ACT-ISOLATE-HOST",
            "title": f"Network-quarantine endpoint '{host}' for forensic triage",
            "target": host,
            "risk_impact": "High — isolates host from internal lateral movement paths",
            "command_preview": f"sentinel-edr isolate --host {host}",
            "requires_human_approval": True,
        })

    if not actions:
        actions.append({
            "action_id": "ACT-MONITOR",
            "title": "Enable enhanced verbose auth/process auditing on affected asset",
            "target": host or "all-assets",
            "risk_impact": "None — read-only telemetry enrichment",
            "command_preview": "auditctl -w /etc/sudoers -p wa -k sudo_changes",
            "requires_human_approval": True,
        })

    return actions


def _optional_llm_summary(prompt: str) -> str | None:
    if not LLM_API_KEY:
        return None
    try:
        endpoint = f"{LLM_BASE_URL.rstrip('/')}/chat/completions"
        payload = json.dumps({
            "model": LLM_MODEL,
            "temperature": 0.2,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are SentinelAI, a defensive Tier-3 SOC Analyst AI. "
                        "Cite exact Event IDs provided. Never invent events or IPs. "
                        "Keep your response concise and structured."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
        }).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {LLM_API_KEY}",
            },
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data["choices"][0]["message"]["content"].strip()
    except Exception:
        return None


def investigate_alert(alert_id: int) -> dict[str, Any] | None:
    alert = get_alert_by_id(alert_id)
    if not alert:
        return None

    cited_events = get_events_by_ids(alert["event_ids"])
    related_events = get_related_events(
        username=alert.get("username"),
        source_ip=alert.get("source_ip"),
        host=alert.get("host"),
        limit=40,
    )

    # Behavioral ML context
    all_events = list_events(limit=500)
    anomaly_report = analyze_behavioral_anomalies(all_events)
    matching_anomalies = [
        a for a in anomaly_report["anomalies"]
        if a["entity"] in {alert.get("source_ip"), alert.get("host")}
    ]

    # RAG retrieval over MITRE ATT&CK and SOC runbooks
    rag_query = (
        f"{alert['rule_id']} {alert['rule_name']} "
        f"{alert.get('mitre_technique') or ''} {alert['explanation']}"
    )
    rag_hits = rag_store.search(rag_query, top_k=3)

    # Build chronological attack chain from cited + correlated events
    seen_ids = set()
    combined_timeline = []
    for ev in sorted(cited_events + related_events, key=lambda e: e["timestamp"]):
        if ev["id"] in seen_ids:
            continue
        seen_ids.add(ev["id"])
        combined_timeline.append(ev)

    attack_chain = [
        {
            "event_id": ev["id"],
            "timestamp": ev["timestamp"],
            "source": ev["source"],
            "event_type": ev["event_type"],
            "host": ev["host"],
            "username": ev.get("username"),
            "src_ip": ev.get("src_ip"),
            "summary": ev["message"][:220],
            "is_primary_evidence": ev["id"] in alert["event_ids"],
        }
        for ev in combined_timeline[:12]
    ]

    # Calculate composite AI Risk Score
    base_risk = alert.get("risk_score") or 70
    ml_boost = max((a["anomaly_score"] for a in matching_anomalies), default=0)
    has_post_auth = any(
        "sudo" in e["event_type"] or "process_created" in e["event_type"]
        for e in combined_timeline
    )
    composite_risk = min(
        99,
        int(round(0.6 * base_risk + 0.4 * ml_boost + (8 if has_post_auth else 0))),
    )

    if composite_risk >= 85 or alert["severity"] == "CRITICAL":
        verdict = "TRUE POSITIVE — ACTIVE COMPROMISE / CRITICAL THREAT"
    elif composite_risk >= 65:
        verdict = "HIGH-CONFIDENCE MALICIOUS ACTIVITY"
    else:
        verdict = "SUSPICIOUS ACTIVITY — ANALYST VERIFICATION ADVISED"

    cited_str = ", ".join(f"#{eid}" for eid in alert["event_ids"][:8])
    ml_note = (
        f"Behavioral ML flagged entity {matching_anomalies[0]['entity']} "
        f"with anomaly score {matching_anomalies[0]['anomaly_score']}/100 "
        f"({'; '.join(matching_anomalies[0]['contributing_factors'][:2])})."
        if matching_anomalies
        else "Behavioral ML baseline collected across active hosts."
    )

    post_auth_note = (
        " Correlated telemetry also reveals privileged/process follow-on activity on the same host/user."
        if has_post_auth
        else ""
    )

    local_summary = (
        f"[{verdict}] Rule {alert['rule_id']} ({alert['rule_name']}) triggered with "
        f"composite risk score {composite_risk}/100. Primary evidence relies on Event(s) {cited_str}. "
        f"{alert['explanation']} {ml_note}{post_auth_note} "
        f"Recommended MITRE playbook: {rag_hits[0]['title']}."
    )

    llm_prompt = (
        f"Alert: {json.dumps(alert)}\n"
        f"Cited Events: {json.dumps(cited_events[:10])}\n"
        f"ML Anomaly Context: {json.dumps(matching_anomalies[:2])}\n"
        f"RAG Guidance: {json.dumps([r['content'] for r in rag_hits])}\n"
        "Write a concise 3-4 sentence Tier-3 SOC executive investigation citing Event IDs (#id)."
    )
    llm_summary = _optional_llm_summary(llm_prompt)

    mitre_mappings = [
        {
            "tactic": alert.get("mitre_tactic") or "Initial Access",
            "technique": alert.get("mitre_technique") or rag_hits[0]["mitre_id"],
        }
    ]
    containment_actions = _build_containment_actions(alert, cited_events)

    record = {
        "alert_id": alert_id,
        "engine_mode": f"llm:{LLM_MODEL}" if llm_summary else "sentinelai-local-reasoner-v1",
        "risk_score": composite_risk,
        "verdict": verdict,
        "executive_summary": llm_summary or local_summary,
        "attack_chain": attack_chain,
        "cited_event_ids": alert["event_ids"],
        "mitre_mappings": mitre_mappings,
        "rag_citations": [
            {
                "id": hit["id"],
                "title": hit["title"],
                "mitre_id": hit["mitre_id"],
                "category": hit["category"],
                "relevance_score": hit["relevance_score"],
                "guidance": hit["content"],
            }
            for hit in rag_hits
        ],
        "containment_actions": containment_actions,
        "approval_status": "pending_approval",
    }

    return save_investigation(record)


def answer_soc_question(question: str) -> dict[str, Any]:
    """
    Interactive AI SOC Copilot grounded in live SQLite events, alerts, ML anomalies, and RAG runbooks.
    """
    alerts = list_alerts(limit=50)
    events = list_events(limit=300)
    anomaly_report = analyze_behavioral_anomalies(events)
    rag_hits = rag_store.search(question, top_k=2)

    ip_match = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", question)
    q_lower = question.lower()

    matching_events = []
    if ip_match:
        target_ip = ip_match[0]
        matching_events = [e for e in events if e.get("src_ip") == target_ip]
    else:
        matching_events = [
            e for e in events
            if any(
                term in f"{e.get('message', '')} {e.get('username', '')} {e.get('host', '')} {e.get('event_type', '')}".lower()
                for term in q_lower.split()
                if len(term) > 3
            )
        ]

    top_anomalies = anomaly_report["anomalies"][:3]
    open_alerts = [a for a in alerts if a.get("status") == "open"]

    context_snapshot = {
        "total_events": len(events),
        "total_alerts": len(alerts),
        "open_alerts": len(open_alerts),
        "top_alerts": [
            {
                "id": a["id"],
                "rule_id": a["rule_id"],
                "severity": a["severity"],
                "source_ip": a.get("source_ip"),
                "username": a.get("username"),
                "explanation": a["explanation"],
            }
            for a in alerts[:5]
        ],
        "top_ml_anomalies": [
            {
                "entity": a["entity"],
                "type": a["entity_type"],
                "score": a["anomaly_score"],
                "factors": a["contributing_factors"],
            }
            for a in top_anomalies
        ],
        "matching_events": [
            {
                "id": e["id"],
                "timestamp": e["timestamp"],
                "event_type": e["event_type"],
                "host": e["host"],
                "username": e.get("username"),
                "src_ip": e.get("src_ip"),
                "message": e["message"][:160],
            }
            for e in matching_events[:6]
        ],
        "rag_runbooks": [{"title": r["title"], "content": r["content"]} for r in rag_hits],
    }

    llm_answer = _optional_llm_summary(
        f"Analyst Question: {question}\n\nLive SOC Context:\n{json.dumps(context_snapshot)}"
    )

    if llm_answer:
        answer_text = llm_answer
        engine_mode = f"llm:{LLM_MODEL}"
    else:
        lines = []
        if ip_match:
            target_ip = ip_match[0]
            ip_alerts = [a for a in alerts if a.get("source_ip") == target_ip]
            lines.append(
                f"Telemetry analysis for `{target_ip}`: found {len(matching_events)} event(s) "
                f"and {len(ip_alerts)} alert(s)."
            )
            if matching_events:
                sample_ids = ", ".join(f"#{e['id']}" for e in matching_events[:5])
                lines.append(
                    f"Observed event types: {', '.join(sorted({e['event_type'] for e in matching_events}))} "
                    f"(cited events: {sample_ids})."
                )
        elif any(k in q_lower for k in ("summarize", "overview", "threat", "status", "alert", "high", "risk")):
            lines.append(
                f"SOC Posture Summary: {len(events)} recent events analyzed, {len(alerts)} total alert(s) "
                f"({len(open_alerts)} open)."
            )
            if alerts:
                top_a = alerts[0]
                lines.append(
                    f"Highest priority alert: Alert #{top_a['id']} [{top_a['severity']}] "
                    f"{top_a['rule_id']} — {top_a['explanation']}"
                )
            if top_anomalies:
                lines.append(
                    "Top ML Behavioral Anomaly: "
                    + ", ".join(f"{a['entity']} ({a['anomaly_score']}/100)" for a in top_anomalies[:2])
                    + "."
                )
        else:
            lines.append(
                f"Matched {len(matching_events)} live telemetry event(s) across {len(alerts)} alert(s)."
            )

        if rag_hits:
            lines.append(f"Runbook Guidance ({rag_hits[0]['title']}): {rag_hits[0]['content']}")

        answer_text = "\n\n".join(lines)
        engine_mode = "sentinelai-local-copilot"

    return {
        "question": question,
        "engine_mode": engine_mode,
        "answer": answer_text,
        "cited_event_ids": [e["id"] for e in matching_events[:8]],
        "related_alerts": [a["id"] for a in alerts[:4]],
        "rag_sources": [
            {"id": r["id"], "title": r["title"], "mitre_id": r["mitre_id"]}
            for r in rag_hits
        ],
    }

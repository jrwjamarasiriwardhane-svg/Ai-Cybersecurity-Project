from collections import Counter, defaultdict
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.ai.anomaly_detector import analyze_behavioral_anomalies
from app.ai.simulator import SCENARIOS, run_simulation
from app.config import LLM_API_KEY, LLM_MODEL
from app.database.database import list_events, list_investigations
from app.detection.alert_service import list_alerts
from app.detection.rules import list_rules
from app.security import AuthPrincipal, require_auth

router = APIRouter()


class SimulationRequest(BaseModel):
    scenario_id: str
    auto_detect: bool = True


@router.get("/dashboard/summary")
def get_dashboard_summary(_principal: AuthPrincipal = Depends(require_auth)):
    events = list_events(limit=500)
    alerts = list_alerts(limit=200)
    investigations = list_investigations(limit=50)
    anomaly_report = analyze_behavioral_anomalies(events)

    severity_counts = Counter(a["severity"] for a in alerts)
    status_counts = Counter(a["status"] for a in alerts)
    source_counts = Counter(e["source"] for e in events)
    mitre_counts = Counter(a.get("mitre_tactic") or "Unmapped" for a in alerts)

    ip_counter = Counter(e["src_ip"] for e in events if e.get("src_ip"))
    user_counter = Counter(e["username"] for e in events if e.get("username"))

    timeline_buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"normal": 0, "suspicious": 0})
    for ev in reversed(events):
        ts_slice = ev["timestamp"][:16].replace("T", " ")
        etype = ev.get("event_type", "")
        is_suspicious = any(k in etype for k in ("failed", "invalid", "sudo", "process_created"))
        if is_suspicious:
            timeline_buckets[ts_slice]["suspicious"] += 1
        else:
            timeline_buckets[ts_slice]["normal"] += 1

    timeline = [
        {"time": k, "normal": v["normal"], "suspicious": v["suspicious"]}
        for k, v in list(timeline_buckets.items())[-16:]
    ]

    top_risk_score = max((a["anomaly_score"] for a in anomaly_report["anomalies"]), default=0)
    open_alerts = status_counts.get("open", 0) + status_counts.get("investigating", 0)

    return {
        "kpis": {
            "total_events": len(events),
            "total_alerts": len(alerts),
            "open_alerts": open_alerts,
            "critical_high_alerts": severity_counts.get("CRITICAL", 0) + severity_counts.get("HIGH", 0),
            "investigations_completed": len(investigations),
            "peak_anomaly_score": top_risk_score,
            "ai_mode": f"LLM ({LLM_MODEL})" if LLM_API_KEY else "IsolationForest + Hybrid RAG",
        },
        "severity_breakdown": dict(severity_counts),
        "status_breakdown": dict(status_counts),
        "source_breakdown": dict(source_counts),
        "mitre_tactics": [{"tactic": k, "count": v} for k, v in mitre_counts.most_common()],
        "top_source_ips": [{"ip": ip, "events": count} for ip, count in ip_counter.most_common(6)],
        "top_targeted_users": [{"username": user, "events": count} for user, count in user_counter.most_common(6)],
        "timeline": timeline,
        "top_anomalies": anomaly_report["anomalies"][:5],
    }


@router.get("/rules")
def get_detection_rules(_principal: AuthPrincipal = Depends(require_auth)):
    return {"count": len(list_rules()), "rules": list_rules()}


@router.get("/simulator/scenarios")
def get_simulation_scenarios(_principal: AuthPrincipal = Depends(require_auth)):
    return {"scenarios": [{"id": sid, **meta} for sid, meta in SCENARIOS.items()]}


@router.post("/simulator/run")
def trigger_simulation(
    payload: SimulationRequest,
    _principal: AuthPrincipal = Depends(require_auth),
):
    try:
        return run_simulation(payload.scenario_id, auto_detect=payload.auto_detect)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))

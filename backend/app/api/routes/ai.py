from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.ai.anomaly_detector import analyze_behavioral_anomalies
from app.ai.evals import run_ai_evals
from app.ai.investigator import answer_soc_question, investigate_alert
from app.ai.rag_knowledge import rag_store
from app.config import LLM_API_KEY, LLM_MODEL
from app.database.database import (
    get_investigation_by_alert,
    list_events,
    list_investigations,
    update_alert_case,
    update_investigation_approval,
)
from app.security import AuthPrincipal, enforce_rate_limit, require_auth

router = APIRouter()


class CopilotRequest(BaseModel):
    question: str = Field(min_length=2, max_length=1000)


class ApprovalRequest(BaseModel):
    decision: Literal["approved", "dismissed"]
    analyst: str = Field(default="SOC Analyst", max_length=120)


@router.get("/status")
def ai_engine_status(_principal: AuthPrincipal = Depends(require_auth)):
    return {
        "anomaly_engine": "Ensemble(IsolationForest + ZScore/Entropy)",
        "rag_engine": "Hybrid(BM25 + TFIDF-TruncatedSVD + RRF)",
        "rag_documents": len(rag_store.documents),
        "investigator_mode": f"llm:{LLM_MODEL}" if LLM_API_KEY else "sentinelai-local-reasoner-v1",
        "llm_configured": bool(LLM_API_KEY),
    }


@router.get("/evals")
def get_ai_evals(
    request: Request,
    _principal: AuthPrincipal = Depends(require_auth),
):
    enforce_rate_limit(request, bucket="ai_evals", ai_endpoint=True)
    return run_ai_evals()


@router.get("/anomalies")
def get_anomalies(
    limit: int = Query(default=500, ge=10, le=2000),
    _principal: AuthPrincipal = Depends(require_auth),
):
    events = list_events(limit=limit)
    return analyze_behavioral_anomalies(events)


@router.post("/investigate/{alert_id}")
def run_ai_investigation(
    alert_id: int,
    request: Request,
    _principal: AuthPrincipal = Depends(require_auth),
):
    enforce_rate_limit(request, bucket="ai_investigate", ai_endpoint=True)
    report = investigate_alert(alert_id)
    if not report:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"status": "success", "investigation": report}


@router.get("/investigations")
def get_all_investigations(
    limit: int = Query(default=50, ge=1, le=200),
    _principal: AuthPrincipal = Depends(require_auth),
):
    items = list_investigations(limit=limit)
    return {"count": len(items), "investigations": items}


@router.get("/investigations/{alert_id}")
def get_single_investigation(
    alert_id: int,
    _principal: AuthPrincipal = Depends(require_auth),
):
    inv = get_investigation_by_alert(alert_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return {"investigation": inv}


@router.post("/investigations/{alert_id}/decision")
def decide_containment(
    alert_id: int,
    payload: ApprovalRequest,
    principal: AuthPrincipal = Depends(require_auth),
):
    inv = get_investigation_by_alert(alert_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    analyst_name = (
        principal.subject if principal.auth_type == "jwt" else payload.analyst
    )
    updated = update_investigation_approval(
        alert_id=alert_id,
        approval_status=payload.decision,
        approved_by=analyst_name,
    )
    if payload.decision == "approved":
        update_alert_case(alert_id, status="resolved")
    else:
        update_alert_case(alert_id, status="false_positive")

    return {"status": "success", "investigation": updated}


@router.post("/ask")
def ask_copilot(
    payload: CopilotRequest,
    request: Request,
    _principal: AuthPrincipal = Depends(require_auth),
):
    enforce_rate_limit(request, bucket="ai_copilot", ai_endpoint=True)
    return answer_soc_question(payload.question)


@router.get("/rag/search")
def search_rag(
    q: str = Query(default="", max_length=300),
    top_k: int = Query(default=4, ge=1, le=10),
    _principal: AuthPrincipal = Depends(require_auth),
):
    results = rag_store.search(q, top_k=top_k)
    return {"query": q, "count": len(results), "results": results}

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app.database.database import get_alert_by_id, get_events_by_ids, update_alert_case
from app.detection.alert_service import list_alerts
from app.security import AuthPrincipal, require_auth

router = APIRouter()


class AlertUpdateRequest(BaseModel):
    status: Literal["open", "investigating", "resolved", "false_positive"] | None = None
    analyst_notes: str | None = Field(default=None, max_length=2000)


@router.get("/")
def get_alerts(
    limit: int = Query(default=100, ge=1, le=1000),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    _principal: AuthPrincipal = Depends(require_auth),
):
    alerts = list_alerts(limit=limit, severity=severity, status=status)
    return {
        "status": "success",
        "count": len(alerts),
        "alerts": alerts,
    }


@router.get("/{alert_id}")
def get_alert_detail(
    alert_id: int,
    _principal: AuthPrincipal = Depends(require_auth),
):
    alert = get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    events = get_events_by_ids(alert["event_ids"])
    return {"alert": alert, "events": events}


@router.patch("/{alert_id}")
def update_alert(
    alert_id: int,
    payload: AlertUpdateRequest,
    _principal: AuthPrincipal = Depends(require_auth),
):
    existing = get_alert_by_id(alert_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Alert not found")
    updated = update_alert_case(
        alert_id=alert_id,
        status=payload.status,
        analyst_notes=payload.analyst_notes,
    )
    return {"status": "success", "alert": updated}

from fastapi import APIRouter, Depends, Header, Query, Request

from app.database.database import insert_events, list_events
from app.schemas.event import EventBatch
from app.security import AuthPrincipal, enforce_rate_limit, require_auth, resolve_principal

router = APIRouter(prefix="/events", tags=["events"])


@router.post("")
def ingest_events(
    batch: EventBatch,
    request: Request,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    enforce_rate_limit(request, bucket="events_ingest")
    resolve_principal(
        x_api_key=x_api_key,
        authorization=authorization,
        allowed_roles=("admin", "analyst", "collector"),
        allow_ingest_key=True,
    )
    count = insert_events(batch.events)
    return {"accepted": count}


@router.get("")
def get_events(
    limit: int = Query(default=100, ge=1, le=500),
    source: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    search: str | None = Query(default=None),
    _principal: AuthPrincipal = Depends(require_auth),
):
    events = list_events(limit=limit, source=source, event_type=event_type, search=search)
    return {"count": len(events), "events": events}

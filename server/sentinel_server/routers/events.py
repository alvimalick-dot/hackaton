"""Event and alert ingest (agent) and single-event lookup (dashboard)."""

from fastapi import APIRouter, Depends
from sentinel_shared.api import (
    AlertBatchRequest,
    AlertBatchResponse,
    EventBatchRequest,
    EventBatchResponse,
)
from sentinel_shared.models import NormalizedEvent
from sentinel_shared.timeutil import utcnow

from .. import convert
from ..context import AppContext
from ..deps import get_ctx, require_agent
from ..errors import not_found
from ..models_db import EventRow
from ..services import hosts, ingest

router = APIRouter()


@router.post(
    "/events/batch",
    response_model=EventBatchResponse,
    tags=["agent"],
    dependencies=[Depends(require_agent)],
)
def events_batch(body: EventBatchRequest, ctx: AppContext = Depends(get_ctx)) -> EventBatchResponse:
    with ctx.unit() as unit:
        hosts.touch(unit.session, body.host_id, utcnow())
        accepted, duplicates = ingest.insert_events(unit, body.host_id, body.events)
    return EventBatchResponse(accepted=accepted, duplicates=duplicates)


@router.post(
    "/alerts",
    response_model=AlertBatchResponse,
    tags=["agent"],
    dependencies=[Depends(require_agent)],
)
def alerts_batch(body: AlertBatchRequest, ctx: AppContext = Depends(get_ctx)) -> AlertBatchResponse:
    return ingest_alerts(ctx, body.host_id, body)


def ingest_alerts(ctx: AppContext, host_id: str, body: AlertBatchRequest) -> AlertBatchResponse:
    now = utcnow()
    s = ctx.settings
    with ctx.unit() as unit:
        hosts.touch(unit.session, host_id, now)
        result = ingest.insert_alerts(
            unit, host_id, body.alerts, s.sentinel_incident_window_min, now
        )
        ingest.schedule_investigations(
            unit, result, ctx.runner, s.sentinel_auto_investigate, s.investigate_delay_s
        )
    return AlertBatchResponse(accepted=result.accepted, incident_ids=result.incident_ids)


@router.get("/events/{event_id}", response_model=NormalizedEvent, tags=["dashboard"])
def get_event(event_id: str, ctx: AppContext = Depends(get_ctx)) -> NormalizedEvent:
    with ctx.db.session() as s:
        row = s.get(EventRow, event_id)
        if row is None:
            raise not_found("Event")
        return convert.event(row)

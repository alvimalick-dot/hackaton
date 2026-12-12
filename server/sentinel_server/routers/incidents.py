"""Incident read endpoints, re-investigation, status changes and feedback."""

from fastapi import APIRouter, Depends, Query
from sentinel_shared.api import (
    FeedbackRequest,
    IncidentDetail,
    OkResponse,
    Page,
    StatusUpdateRequest,
    StepsResponse,
    TimelineResponse,
)
from sentinel_shared.enums import EventType, IncidentStatus, Severity, StepKind
from sentinel_shared.ids import new_id
from sentinel_shared.models import (
    Feedback,
    Incident,
    IncidentGraph,
    InvestigationStep,
    NormalizedEvent,
    Report,
)
from sentinel_shared.timeutil import utcnow
from sqlalchemy.orm import Session

from .. import convert
from ..context import AppContext
from ..deps import get_ctx
from ..errors import ApiError, not_found
from ..models_db import FeedbackRow, IncidentRow, ReportRow
from ..services import actions, graph, incidents

router = APIRouter(prefix="/incidents", tags=["dashboard"])


def _report(session: Session, inc: IncidentRow) -> Report | None:
    if not inc.report_id:
        return None
    row = session.get(ReportRow, inc.report_id)
    return convert.report(row) if row else None


@router.get("", response_model=Page[Incident])
def list_incidents(
    status: IncidentStatus | None = None,
    severity: Severity | None = None,
    host_id: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    sort: str = "-created_at",
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    ctx: AppContext = Depends(get_ctx),
) -> Page[Incident]:
    with ctx.db.session() as s:
        items, total = incidents.list_incidents(
            s,
            status=status,
            severity=severity,
            host_id=host_id,
            q=q or None,
            sort=sort,
            page=page,
            page_size=page_size,
        )
    return Page[Incident](items=items, total=total, page=page, page_size=page_size)


@router.get("/{incident_id}", response_model=IncidentDetail)
def get_incident(incident_id: str, ctx: AppContext = Depends(get_ctx)) -> IncidentDetail:
    with ctx.db.session() as s:
        inc = incidents.get_row(s, incident_id)
        base = incidents.to_model(s, inc)
        return IncidentDetail(
            **base.model_dump(),
            alerts=incidents.alerts_as_models(s, incident_id),
            actions=actions.list_for_incident(s, incident_id),
        )


@router.get("/{incident_id}/steps", response_model=StepsResponse)
def get_steps(
    incident_id: str, after_seq: int = Query(default=0, ge=0), ctx: AppContext = Depends(get_ctx)
) -> StepsResponse:
    with ctx.db.session() as s:
        incidents.get_row(s, incident_id)
        return StepsResponse(items=incidents.steps_after(s, incident_id, after_seq))


@router.get("/{incident_id}/timeline", response_model=TimelineResponse)
def get_timeline(incident_id: str, ctx: AppContext = Depends(get_ctx)) -> TimelineResponse:
    with ctx.db.session() as s:
        inc = incidents.get_row(s, incident_id)
        scope = incidents.compute_scope(s, inc)
        items = graph.build_timeline(
            scope.events, incidents.alerts_as_models(s, incident_id), _report(s, inc)
        )
    return TimelineResponse(items=items)


@router.get("/{incident_id}/graph", response_model=IncidentGraph)
def get_graph(incident_id: str, ctx: AppContext = Depends(get_ctx)) -> IncidentGraph:
    with ctx.db.session() as s:
        inc = incidents.get_row(s, incident_id)
        model = incidents.to_model(s, inc)
        scope = incidents.compute_scope(s, inc)
        return graph.build_graph(
            inc.host_id, model.host_label, scope.events, incidents.alerts_as_models(s, incident_id)
        )


@router.get("/{incident_id}/events", response_model=Page[NormalizedEvent])
def get_events(
    incident_id: str,
    event_type: EventType | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=500),
    ctx: AppContext = Depends(get_ctx),
) -> Page[NormalizedEvent]:
    with ctx.db.session() as s:
        scope = incidents.compute_scope(s, incidents.get_row(s, incident_id))
    events = [e for e in scope.events if event_type is None or e.event_type == event_type]
    start = (page - 1) * page_size
    return Page[NormalizedEvent](
        items=events[start : start + page_size], total=len(events), page=page, page_size=page_size
    )


@router.get("/{incident_id}/report", response_model=Report)
def get_report(incident_id: str, ctx: AppContext = Depends(get_ctx)) -> Report:
    with ctx.db.session() as s:
        report = _report(s, incidents.get_row(s, incident_id))
    if report is None:
        raise not_found("Report")
    return report


@router.post("/{incident_id}/investigate", response_model=OkResponse)
def investigate(incident_id: str, ctx: AppContext = Depends(get_ctx)) -> OkResponse:
    with ctx.db.session() as s:
        inc = incidents.get_row(s, incident_id)
        if not incidents.is_open(inc):
            raise ApiError(409, "conflict", f"Incident is {inc.status}")
    if ctx.runner is None:
        raise ApiError(503, "unavailable", "Investigation runner not started")
    ctx.runner.start(incident_id)
    return OkResponse()


def _note_step(
    unit_session: Session, incident_id: str, title: str, note: str | None
) -> InvestigationStep:
    return incidents.add_step(
        unit_session,
        InvestigationStep(
            step_id=new_id("stp"),
            incident_id=incident_id,
            seq=1,
            ts=utcnow(),
            kind=StepKind.info,
            title=title,
            content=note or "",
            data={"source": "admin"},
        ),
    )


@router.post("/{incident_id}/status", response_model=Incident)
def set_status(
    incident_id: str, body: StatusUpdateRequest, ctx: AppContext = Depends(get_ctx)
) -> Incident:
    with ctx.unit() as unit:
        inc = incidents.get_row(unit.session, incident_id)
        incidents.set_status(unit.session, inc, body.status, utcnow())
        step = _note_step(
            unit.session, incident_id, f"Admin set status to {body.status.value}", body.note
        )
        model = incidents.to_model(unit.session, inc)
        unit.publish("investigation.step", step)
        unit.publish("incident.updated", model)
    return model


@router.post("/{incident_id}/feedback", response_model=Feedback)
def feedback(
    incident_id: str, body: FeedbackRequest, ctx: AppContext = Depends(get_ctx)
) -> Feedback:
    if (body.allow_kind is None) != (body.allow_value is None or body.allow_value == ""):
        raise ApiError(422, "validation_error", "allow_kind and allow_value must be given together")
    now = utcnow()
    with ctx.unit() as unit:
        inc = incidents.get_row(unit.session, incident_id)
        row = FeedbackRow(
            feedback_id=new_id("fb"),
            incident_id=incident_id,
            kind=body.kind,
            allow_kind=body.allow_kind,
            allow_value=body.allow_value or None,
            note=body.note,
            created_at=now,
        )
        unit.session.add(row)
        if body.kind == "false_positive" and incidents.is_open(inc):
            incidents.set_status(unit.session, inc, IncidentStatus.false_positive, now)
            unit.publish("incident.updated", incidents.to_model(unit.session, inc))
        return convert.feedback(row)

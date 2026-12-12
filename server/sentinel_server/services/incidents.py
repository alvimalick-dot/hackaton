"""Incidents: grouping, numbering, status machine, scope, queries (section 9.4)."""

import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sentinel_shared.enums import OPEN_INCIDENT_STATUSES, EventType, IncidentStatus, Severity
from sentinel_shared.ids import new_id
from sentinel_shared.models import Alert, Incident, InvestigationStep, NormalizedEvent
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from .. import convert
from ..errors import ApiError, conflict, not_found
from ..models_db import AlertRow, EventRow, HostRow, IncidentRow, StepRow

log = logging.getLogger(__name__)

CLOSED = frozenset({IncidentStatus.resolved, IncidentStatus.false_positive})
_OPEN = [s.value for s in OPEN_INCIDENT_STATUSES]
_ADMIN_STATUSES = frozenset({IncidentStatus.resolved, IncidentStatus.false_positive})
_RERUN_FROM = frozenset({IncidentStatus.awaiting_approval, IncidentStatus.contained})
_SEVERITY_SQL_RANK = case({s.value: s.rank for s in Severity}, value=IncidentRow.severity, else_=-1)

SCOPE_BEFORE = timedelta(minutes=5)
SCOPE_AFTER = timedelta(minutes=10)
ANCESTOR_LEVELS = 3

_step_lock = threading.Lock()


# --- reads -------------------------------------------------------------------------


def get_row(session: Session, incident_id: str) -> IncidentRow:
    row = session.get(IncidentRow, incident_id)
    if row is None:
        raise not_found("Incident")
    return row


def to_model(session: Session, row: IncidentRow) -> Incident:
    label = session.scalar(select(HostRow.label).where(HostRow.host_id == row.host_id))
    return convert.incident(row, label or row.host_id)


def alerts_of(session: Session, incident_id: str) -> list[AlertRow]:
    return list(
        session.scalars(
            select(AlertRow).where(AlertRow.incident_id == incident_id).order_by(AlertRow.ts)
        ).all()
    )


SORTABLE = {
    "created_at": IncidentRow.created_at,
    "updated_at": IncidentRow.updated_at,
    "last_seen": IncidentRow.last_seen,
    "first_seen": IncidentRow.first_seen,
    "number": IncidentRow.number,
    "severity": _SEVERITY_SQL_RANK,
    "alert_count": IncidentRow.alert_count,
}


def list_incidents(
    session: Session,
    *,
    status: IncidentStatus | None,
    severity: Severity | None,
    host_id: str | None,
    q: str | None,
    sort: str,
    page: int,
    page_size: int,
) -> tuple[list[Incident], int]:
    stmt = select(IncidentRow)
    if status is not None:
        stmt = stmt.where(IncidentRow.status == status.value)
    if severity is not None:
        stmt = stmt.where(IncidentRow.severity == severity.value)
    if host_id:
        stmt = stmt.where(IncidentRow.host_id == host_id)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(
            or_(
                IncidentRow.title.ilike(like),
                IncidentRow.number.ilike(like),
                IncidentRow.summary.ilike(like),
            )
        )
    total = session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    desc = sort.startswith("-")
    key = sort.lstrip("-+")
    if key not in SORTABLE:
        raise ApiError(422, "validation_error", "Invalid sort field", {"allowed": sorted(SORTABLE)})
    column = SORTABLE[key]
    stmt = stmt.order_by(column.desc() if desc else column.asc(), IncidentRow.number.desc())
    rows = session.scalars(stmt.offset((page - 1) * page_size).limit(page_size)).all()
    return [to_model(session, r) for r in rows], total


def recent(session: Session, limit: int, host_id: str | None = None) -> list[Incident]:
    stmt = select(IncidentRow).order_by(IncidentRow.created_at.desc(), IncidentRow.number.desc())
    if host_id:
        stmt = stmt.where(IncidentRow.host_id == host_id)
    return [to_model(session, r) for r in session.scalars(stmt.limit(limit)).all()]


# --- grouping ----------------------------------------------------------------------


@dataclass
class AttachResult:
    incident: IncidentRow
    created: bool
    rerun: bool


def _next_number(session: Session) -> str:
    current = session.scalar(select(func.max(IncidentRow.number)))
    n = int(current.split("-")[1]) + 1 if current else 1
    return f"INC-{n:04d}"


def attach_alert(session: Session, alert: AlertRow, window_min: int, now: datetime) -> AttachResult:
    """Attach an alert to the open incident on its host within the window, else open one."""
    window = timedelta(minutes=window_min)
    candidate = session.scalar(
        select(IncidentRow)
        .where(IncidentRow.host_id == alert.host_id, IncidentRow.status.in_(_OPEN))
        .order_by(IncidentRow.last_seen.desc())
        .limit(1)
    )
    created = False
    if candidate is None or abs(alert.ts - candidate.last_seen) > window:
        candidate = IncidentRow(
            incident_id=new_id("inc"),
            number=_next_number(session),
            host_id=alert.host_id,
            title=alert.title,
            severity=alert.severity,
            status=IncidentStatus.new.value,
            alert_count=0,
            first_seen=alert.ts,
            last_seen=alert.ts,
            created_at=now,
            updated_at=now,
        )
        session.add(candidate)
        created = True
        log.info("opened incident %s on host %s", candidate.number, alert.host_id)

    alert.incident_id = candidate.incident_id
    session.flush()
    recompute(session, candidate, now)

    rerun = (
        not created
        and IncidentStatus(candidate.status) in _RERUN_FROM
        and Severity(alert.severity).rank >= Severity.high.rank
    )
    if rerun:
        candidate.status = IncidentStatus.investigating.value
    return AttachResult(candidate, created, rerun)


def recompute(session: Session, inc: IncidentRow, now: datetime) -> None:
    """Severity = max, counts, window, title and primary process from the alerts."""
    alerts = alerts_of(session, inc.incident_id)
    if not alerts:
        return
    top = max(alerts, key=lambda a: (Severity(a.severity).rank, -a.ts.timestamp()))
    inc.severity = top.severity
    inc.alert_count = len(alerts)
    inc.first_seen = min(a.ts for a in alerts)
    inc.last_seen = max(a.ts for a in alerts)
    if inc.report_id is None:
        inc.title = top.title
    high = [a for a in alerts if Severity(a.severity).rank >= Severity.high.rank and a.process_guid]
    inc.primary_process_guid = (
        high[0].process_guid
        if high
        else next((a.process_guid for a in alerts if a.process_guid), None)
    )
    inc.updated_at = now


def set_status(session: Session, inc: IncidentRow, status: IncidentStatus, now: datetime) -> None:
    """Admin transition: any open status → resolved | false_positive."""
    if status not in _ADMIN_STATUSES:
        raise ApiError(
            422,
            "validation_error",
            "Status can only be set to resolved or false_positive",
            {"allowed": sorted(s.value for s in _ADMIN_STATUSES)},
        )
    if IncidentStatus(inc.status) in CLOSED:
        raise conflict(f"Incident is already {inc.status}")
    inc.status = status.value
    inc.updated_at = now


def is_open(inc: IncidentRow) -> bool:
    return IncidentStatus(inc.status) not in CLOSED


# --- steps -------------------------------------------------------------------------


def add_step(session: Session, step: InvestigationStep) -> InvestigationStep:
    """Persist a step with the next free `seq` for its incident (re-runs append)."""
    with _step_lock:
        current = session.scalar(
            select(func.max(StepRow.seq)).where(StepRow.incident_id == step.incident_id)
        )
        stored = step.model_copy(update={"seq": (current or 0) + 1})
        if session.get(StepRow, stored.step_id) is not None:
            stored = stored.model_copy(update={"step_id": new_id("stp")})
        session.add(
            StepRow(
                step_id=stored.step_id,
                incident_id=stored.incident_id,
                seq=stored.seq,
                ts=stored.ts,
                kind=stored.kind.value,
                title=stored.title,
                content=stored.content,
                data=stored.data,
            )
        )
        session.flush()
    return stored


def steps_after(session: Session, incident_id: str, after_seq: int) -> list[InvestigationStep]:
    rows = session.scalars(
        select(StepRow)
        .where(StepRow.incident_id == incident_id, StepRow.seq > after_seq)
        .order_by(StepRow.seq)
    ).all()
    return [convert.step(r) for r in rows]


# --- scope -------------------------------------------------------------------------


@dataclass
class Scope:
    process_guids: set[str]
    start: datetime
    end: datetime
    events: list[NormalizedEvent] = field(default_factory=list)

    @property
    def event_ids(self) -> set[str]:
        return {e.event_id for e in self.events}


def _start_event(session: Session, host_id: str, guid: str) -> EventRow | None:
    return session.scalar(
        select(EventRow)
        .where(
            EventRow.host_id == host_id,
            EventRow.process_guid == guid,
            EventRow.event_type == EventType.process_start.value,
        )
        .limit(1)
    )


def descendants(
    session: Session, host_id: str, roots: set[str], depth: int | None = None
) -> set[str]:
    found: set[str] = set()
    frontier = set(roots)
    level = 0
    while frontier and (depth is None or level < depth):
        children = set(
            session.scalars(
                select(EventRow.process_guid).where(
                    EventRow.host_id == host_id,
                    EventRow.event_type == EventType.process_start.value,
                    EventRow.parent_process_guid.in_(frontier),
                    EventRow.process_guid.is_not(None),
                )
            ).all()
        )
        frontier = children - found - roots
        found |= frontier
        level += 1
    return found


def ancestors(session: Session, host_id: str, guid: str, levels: int) -> list[str]:
    out: list[str] = []
    current = guid
    for _ in range(levels):
        start = _start_event(session, host_id, current)
        if start is None or not start.parent_process_guid or start.parent_process_guid in out:
            break
        out.append(start.parent_process_guid)
        current = start.parent_process_guid
    return out


def compute_scope(session: Session, inc: IncidentRow) -> Scope:
    """Alert processes + descendants (any depth) + ancestors (3 levels); their events in
    [first_seen − 5 min, last_seen + 10 min] plus all trigger events."""
    alerts = alerts_of(session, inc.incident_id)
    roots = {a.process_guid for a in alerts if a.process_guid}
    guids = set(roots) | descendants(session, inc.host_id, roots)
    for root in roots:
        guids.update(ancestors(session, inc.host_id, root, ANCESTOR_LEVELS))
    start, end = inc.first_seen - SCOPE_BEFORE, inc.last_seen + SCOPE_AFTER
    trigger_ids = {eid for a in alerts for eid in a.trigger_event_ids}

    rows: dict[str, EventRow] = {}
    if guids:
        for row in session.scalars(
            select(EventRow).where(
                EventRow.host_id == inc.host_id,
                EventRow.process_guid.in_(guids),
                EventRow.ts >= start,
                EventRow.ts <= end,
            )
        ).all():
            rows[row.event_id] = row
    missing = trigger_ids - rows.keys()
    if missing:
        for row in session.scalars(select(EventRow).where(EventRow.event_id.in_(missing))).all():
            if row.host_id == inc.host_id:
                rows[row.event_id] = row
    events = sorted((convert.event(r) for r in rows.values()), key=lambda e: (e.ts, e.record_id))
    return Scope(guids, start, end, events)


def alerts_as_models(session: Session, incident_id: str) -> list[Alert]:
    return [convert.alert(a) for a in alerts_of(session, incident_id)]

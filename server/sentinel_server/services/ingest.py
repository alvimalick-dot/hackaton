"""Event batch insert (dedupe on host+source+record_id) and alert insert."""

import logging
from dataclasses import dataclass
from datetime import datetime

from sentinel_shared.models import Alert, NormalizedEvent
from sqlalchemy import select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from ..context import Unit
from ..errors import unprocessable
from ..models_db import AlertRow, EventRow
from . import incidents

log = logging.getLogger(__name__)


def _check_host(host_id: str, items: list[NormalizedEvent] | list[Alert], what: str) -> None:
    wrong = [i for i, item in enumerate(items) if item.host_id != host_id]
    if wrong:
        raise unprocessable(
            f"{what} host_id does not match the batch host_id", {"indexes": wrong[:20]}
        )


def insert_events(unit: Unit, host_id: str, events: list[NormalizedEvent]) -> tuple[int, int]:
    """Returns (accepted, duplicates). Duplicates are same (host, source, record_id) or event_id."""
    _check_host(host_id, events, "event")
    accepted = 0
    for ev in events:
        values = {
            "event_id": ev.event_id,
            "host_id": ev.host_id,
            "ts": ev.ts,
            "source": ev.source.value,
            "source_event_id": ev.source_event_id,
            "record_id": ev.record_id,
            "event_type": ev.event_type.value,
            "process_guid": ev.process_guid,
            "pid": ev.pid,
            "image": ev.image,
            "command_line": ev.command_line,
            "user": ev.user,
            "parent_process_guid": ev.parent_process_guid,
            "parent_image": ev.parent_image,
            "target_path": ev.target_path,
            "dst_ip": ev.dst_ip,
            "dst_port": ev.dst_port,
            "dst_hostname": ev.dst_hostname,
            "dns_query": ev.dns_query,
            "sha256": ev.sha256,
            "tags": ev.tags,
            "raw": ev.raw,
            "full": ev.model_dump(mode="json"),
        }
        result = unit.session.execute(
            sqlite_insert(EventRow).values(**values).on_conflict_do_nothing()
        )
        accepted += result.rowcount or 0
    return accepted, len(events) - accepted


@dataclass
class AlertIngest:
    accepted: int
    incident_ids: list[str]
    created: list[str]
    rerun: list[str]


def insert_alerts(
    unit: Unit, host_id: str, alerts: list[Alert], window_min: int, now: datetime
) -> AlertIngest:
    """Store new alerts and group them into incidents. Re-sent alert IDs are ignored."""
    _check_host(host_id, alerts, "alert")
    session = unit.session
    accepted = 0
    incident_ids: list[str] = []
    created: list[str] = []
    rerun: list[str] = []
    touched: dict[str, incidents.IncidentRow] = {}
    for alert in sorted(alerts, key=lambda a: a.ts):
        existing = session.get(AlertRow, alert.alert_id)
        if existing is not None:
            if existing.incident_id and existing.incident_id not in incident_ids:
                incident_ids.append(existing.incident_id)
            continue
        known = set(
            session.scalars(
                select(EventRow.event_id).where(EventRow.event_id.in_(alert.trigger_event_ids))
            ).all()
        )
        if len(known) < len(alert.trigger_event_ids):
            log.warning("alert %s references trigger events not (yet) stored", alert.alert_id)
        row = AlertRow(
            alert_id=alert.alert_id,
            host_id=alert.host_id,
            incident_id=None,
            rule_id=alert.rule_id,
            rule_name=alert.rule_name,
            severity=alert.severity.value,
            ts=alert.ts,
            title=alert.title,
            description=alert.description,
            mitre=alert.mitre,
            trigger_event_ids=alert.trigger_event_ids,
            process_guid=alert.process_guid,
        )
        session.add(row)
        session.flush()
        result = incidents.attach_alert(session, row, window_min, now)
        accepted += 1
        iid = result.incident.incident_id
        touched[iid] = result.incident
        if iid not in incident_ids:
            incident_ids.append(iid)
        if result.created:
            created.append(iid)
        if result.rerun and iid not in rerun:
            rerun.append(iid)

    for iid, row in touched.items():
        model = incidents.to_model(session, row)
        unit.publish("incident.created" if iid in created else "incident.updated", model)
    return AlertIngest(accepted, incident_ids, created, rerun)


def schedule_investigations(
    unit: Unit, result: AlertIngest, runner, auto: bool, delay_s: float
) -> None:  # type: ignore[no-untyped-def]
    """After commit: start (re-)investigations for new or escalated incidents."""
    if not auto or runner is None:
        return
    for iid in dict.fromkeys(result.created + result.rerun):
        unit.after_commit(lambda iid=iid: runner.schedule(iid, delay_s))

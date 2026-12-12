"""Hosts: registration, heartbeat, online/offline status, risk summary."""

import logging
from datetime import datetime

from sentinel_shared.api import HeartbeatRequest, RegisterRequest
from sentinel_shared.enums import OPEN_INCIDENT_STATUSES, HostStatus, Severity
from sentinel_shared.ids import new_id
from sentinel_shared.models import Host
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import convert
from ..config import Settings
from ..errors import not_found
from ..models_db import HostRow, IncidentRow

log = logging.getLogger(__name__)

_OPEN = [s.value for s in OPEN_INCIDENT_STATUSES]


def get_row(session: Session, host_id: str) -> HostRow:
    row = session.get(HostRow, host_id)
    if row is None:
        raise not_found("Host")
    return row


def to_model(session: Session, row: HostRow, settings: Settings, now: datetime) -> Host:
    severities = session.scalars(
        select(IncidentRow.severity).where(
            IncidentRow.host_id == row.host_id, IncidentRow.status.in_(_OPEN)
        )
    ).all()
    max_sev = Severity.max(*(Severity(s) for s in severities))
    status = convert.host_status(row.last_seen, now, settings.host_offline_after_s)
    return convert.host(row, status, len(severities), max_sev)


def list_hosts(session: Session, settings: Settings, now: datetime) -> list[Host]:
    rows = session.scalars(select(HostRow).order_by(HostRow.label)).all()
    return [to_model(session, r, settings, now) for r in rows]


def register(session: Session, req: RegisterRequest, now: datetime) -> HostRow:
    """Same hostname returns the same host_id (6.4)."""
    row = session.scalar(select(HostRow).where(HostRow.hostname == req.hostname))
    if row is None:
        row = HostRow(
            host_id=new_id("host"),
            hostname=req.hostname,
            label=req.label or req.hostname,
            os_version=req.os_version,
            ip=req.ip,
            agent_version=req.agent_version,
            first_seen=now,
            last_seen=now,
        )
        session.add(row)
        log.info("registered new host %s", row.host_id)
    else:
        row.label = req.label or row.label
        row.os_version = req.os_version
        row.ip = req.ip
        row.agent_version = req.agent_version
        row.last_seen = now
    session.flush()
    return row


def heartbeat(session: Session, req: HeartbeatRequest, now: datetime) -> HostRow:
    row = get_row(session, req.host_id)
    row.ip = req.ip
    row.last_seen = now
    return row


def touch(session: Session, host_id: str, now: datetime) -> HostRow:
    """Any authenticated agent call proves the host is alive; unknown hosts are rejected."""
    row = get_row(session, host_id)
    row.last_seen = now
    return row


class HostStatusMonitor:
    """Remembers each host's last status so changes can be broadcast."""

    def __init__(self) -> None:
        self._last: dict[str, HostStatus] = {}

    def changed(self, session: Session, settings: Settings, now: datetime) -> list[Host]:
        out: list[Host] = []
        for host in list_hosts(session, settings, now):
            if self._last.get(host.host_id) != host.status:
                if host.host_id in self._last:
                    out.append(host)
                self._last[host.host_id] = host.status
        return out

    def note(self, host: Host) -> None:
        self._last[host.host_id] = host.status

"""Database tables (docs/06-contracts.md section 6.7).

Timestamps are stored as fixed-width ISO-8601 `...Z` text, so string order equals time
order and timezone information is never lost. JSON columns are stored as TEXT.
"""

from datetime import datetime
from typing import Any

from sentinel_shared.timeutil import format_ts, parse_ts
from sqlalchemy import JSON, Boolean, Float, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator


class UtcDateTime(TypeDecorator[datetime]):
    impl = String(24)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> str | None:
        return None if value is None else format_ts(value)

    def process_result_value(self, value: str | None, dialect: Dialect) -> datetime | None:
        return None if value is None else parse_ts(value)


class Base(DeclarativeBase):
    type_annotation_map = {datetime: UtcDateTime, dict[str, Any]: JSON, list[Any]: JSON}


class HostRow(Base):
    __tablename__ = "hosts"
    host_id: Mapped[str] = mapped_column(String, primary_key=True)
    hostname: Mapped[str] = mapped_column(String, unique=True)
    label: Mapped[str] = mapped_column(String)
    os_version: Mapped[str] = mapped_column(String)
    ip: Mapped[str] = mapped_column(String)
    agent_version: Mapped[str] = mapped_column(String)
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]


class EventRow(Base):
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("host_id", "source", "record_id", name="uq_events_dedupe"),
        Index("ix_events_host_ts", "host_id", "ts"),
        Index("ix_events_process_guid", "process_guid"),
        Index("ix_events_parent_process_guid", "parent_process_guid"),
    )
    event_id: Mapped[str] = mapped_column(String, primary_key=True)
    host_id: Mapped[str] = mapped_column(String)
    ts: Mapped[datetime]
    source: Mapped[str] = mapped_column(String)
    source_event_id: Mapped[int] = mapped_column(Integer)
    record_id: Mapped[int] = mapped_column(Integer)
    event_type: Mapped[str] = mapped_column(String)
    process_guid: Mapped[str | None] = mapped_column(String)
    pid: Mapped[int | None] = mapped_column(Integer)
    image: Mapped[str | None] = mapped_column(Text)
    command_line: Mapped[str | None] = mapped_column(Text)
    user: Mapped[str | None] = mapped_column(String)
    parent_process_guid: Mapped[str | None] = mapped_column(String)
    parent_image: Mapped[str | None] = mapped_column(Text)
    target_path: Mapped[str | None] = mapped_column(Text)
    dst_ip: Mapped[str | None] = mapped_column(String)
    dst_port: Mapped[int | None] = mapped_column(Integer)
    dst_hostname: Mapped[str | None] = mapped_column(String)
    dns_query: Mapped[str | None] = mapped_column(String)
    sha256: Mapped[str | None] = mapped_column(String)
    tags: Mapped[list[Any]]
    raw: Mapped[dict[str, Any]]
    full: Mapped[dict[str, Any]]


class AlertRow(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_incident", "incident_id"),)
    alert_id: Mapped[str] = mapped_column(String, primary_key=True)
    host_id: Mapped[str] = mapped_column(String)
    incident_id: Mapped[str | None] = mapped_column(String)
    rule_id: Mapped[str] = mapped_column(String)
    rule_name: Mapped[str] = mapped_column(String)
    severity: Mapped[str] = mapped_column(String)
    ts: Mapped[datetime]
    title: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text)
    mitre: Mapped[list[Any]]
    trigger_event_ids: Mapped[list[Any]]
    process_guid: Mapped[str | None] = mapped_column(String)


class IncidentRow(Base):
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_host", "host_id"),)
    incident_id: Mapped[str] = mapped_column(String, primary_key=True)
    number: Mapped[str] = mapped_column(String, unique=True)
    host_id: Mapped[str] = mapped_column(String)
    title: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String)
    verdict: Mapped[str | None] = mapped_column(String)
    confidence: Mapped[float | None] = mapped_column(Float)
    summary: Mapped[str | None] = mapped_column(Text)
    primary_process_guid: Mapped[str | None] = mapped_column(String)
    alert_count: Mapped[int] = mapped_column(Integer, default=0)
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    created_at: Mapped[datetime]
    updated_at: Mapped[datetime]
    report_id: Mapped[str | None] = mapped_column(String)


class StepRow(Base):
    __tablename__ = "investigation_steps"
    __table_args__ = (UniqueConstraint("incident_id", "seq", name="uq_steps_seq"),)
    step_id: Mapped[str] = mapped_column(String, primary_key=True)
    incident_id: Mapped[str] = mapped_column(String)
    seq: Mapped[int] = mapped_column(Integer)
    ts: Mapped[datetime]
    kind: Mapped[str] = mapped_column(String)
    title: Mapped[str] = mapped_column(Text)
    content: Mapped[str] = mapped_column(Text)
    data: Mapped[dict[str, Any]]


class ReportRow(Base):
    __tablename__ = "reports"
    __table_args__ = (Index("ix_reports_incident", "incident_id"),)
    report_id: Mapped[str] = mapped_column(String, primary_key=True)
    incident_id: Mapped[str] = mapped_column(String)
    created_at: Mapped[datetime]
    full: Mapped[dict[str, Any]]


class ActionRow(Base):
    __tablename__ = "actions"
    __table_args__ = (Index("ix_actions_incident", "incident_id"),)
    action_id: Mapped[str] = mapped_column(String, primary_key=True)
    incident_id: Mapped[str] = mapped_column(String)
    host_id: Mapped[str] = mapped_column(String)
    action_type: Mapped[str] = mapped_column(String)
    target: Mapped[dict[str, Any]]
    reason: Mapped[str] = mapped_column(Text)
    risk: Mapped[str] = mapped_column(Text)
    reversible: Mapped[bool] = mapped_column(Boolean)
    evidence_event_ids: Mapped[list[Any]]
    status: Mapped[str] = mapped_column(String)
    created_at: Mapped[datetime]
    decided_at: Mapped[datetime | None]
    decided_by: Mapped[str | None] = mapped_column(String)
    executed_at: Mapped[datetime | None]
    result_message: Mapped[str | None] = mapped_column(Text)
    undo_data: Mapped[dict[str, Any] | None] = mapped_column(JSON)


class CommandRow(Base):
    __tablename__ = "commands"
    __table_args__ = (Index("ix_commands_host_status", "host_id", "status"),)
    command_id: Mapped[str] = mapped_column(String, primary_key=True)
    host_id: Mapped[str] = mapped_column(String)
    action_id: Mapped[str] = mapped_column(String)
    kind: Mapped[str] = mapped_column(String)
    action_type: Mapped[str] = mapped_column(String)
    target: Mapped[dict[str, Any]]
    undo_data: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    created_at: Mapped[datetime]
    expires_at: Mapped[datetime]
    status: Mapped[str] = mapped_column(String)


class FeedbackRow(Base):
    __tablename__ = "feedback"
    feedback_id: Mapped[str] = mapped_column(String, primary_key=True)
    incident_id: Mapped[str] = mapped_column(String)
    kind: Mapped[str] = mapped_column(String)
    allow_kind: Mapped[str | None] = mapped_column(String)
    allow_value: Mapped[str | None] = mapped_column(Text)
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime]


class LabRunRow(Base):
    __tablename__ = "lab_runs"
    run_id: Mapped[str] = mapped_column(String, primary_key=True)
    started_at: Mapped[datetime]
    results: Mapped[list[Any]]

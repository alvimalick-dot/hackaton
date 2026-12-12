"""Database rows → shared contract models."""

from datetime import datetime, timedelta

from sentinel_shared.enums import HostStatus, Severity
from sentinel_shared.models import (
    Action,
    ActionTarget,
    Alert,
    Command,
    Feedback,
    Host,
    Incident,
    InvestigationStep,
    NormalizedEvent,
    Report,
)

from .models_db import (
    ActionRow,
    AlertRow,
    CommandRow,
    EventRow,
    FeedbackRow,
    HostRow,
    IncidentRow,
    ReportRow,
    StepRow,
)


def host_status(last_seen: datetime, now: datetime, offline_after_s: float) -> HostStatus:
    fresh = now - last_seen <= timedelta(seconds=offline_after_s)
    return HostStatus.online if fresh else HostStatus.offline


def host(
    row: HostRow,
    status: HostStatus,
    open_incidents: int = 0,
    max_severity: Severity | None = None,
) -> Host:
    return Host(
        host_id=row.host_id,
        hostname=row.hostname,
        label=row.label,
        os_version=row.os_version,
        ip=row.ip,
        agent_version=row.agent_version,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
        status=status,
        open_incidents=open_incidents,
        max_severity=max_severity,
    )


def incident(row: IncidentRow, host_label: str) -> Incident:
    return Incident(
        incident_id=row.incident_id,
        number=row.number,
        host_id=row.host_id,
        host_label=host_label,
        title=row.title,
        severity=Severity(row.severity),
        status=row.status,
        verdict=row.verdict,
        confidence=row.confidence,
        summary=row.summary,
        primary_process_guid=row.primary_process_guid,
        alert_count=row.alert_count,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
        created_at=row.created_at,
        updated_at=row.updated_at,
        report_id=row.report_id,
    )


def alert(row: AlertRow) -> Alert:
    return Alert(
        alert_id=row.alert_id,
        host_id=row.host_id,
        rule_id=row.rule_id,
        rule_name=row.rule_name,
        severity=Severity(row.severity),
        ts=row.ts,
        title=row.title,
        description=row.description,
        mitre=list(row.mitre),
        trigger_event_ids=list(row.trigger_event_ids),
        process_guid=row.process_guid,
        incident_id=row.incident_id,
    )


def event(row: EventRow) -> NormalizedEvent:
    return NormalizedEvent.model_validate(row.full)


def step(row: StepRow) -> InvestigationStep:
    return InvestigationStep(
        step_id=row.step_id,
        incident_id=row.incident_id,
        seq=row.seq,
        ts=row.ts,
        kind=row.kind,
        title=row.title,
        content=row.content,
        data=dict(row.data),
    )


def report(row: ReportRow) -> Report:
    return Report.model_validate(row.full)


def action(row: ActionRow) -> Action:
    return Action(
        action_id=row.action_id,
        incident_id=row.incident_id,
        host_id=row.host_id,
        action_type=row.action_type,
        target=ActionTarget.model_validate(row.target),
        reason=row.reason,
        risk=row.risk,
        reversible=row.reversible,
        evidence_event_ids=list(row.evidence_event_ids),
        status=row.status,
        created_at=row.created_at,
        decided_at=row.decided_at,
        decided_by=row.decided_by,
        executed_at=row.executed_at,
        result_message=row.result_message,
        undo_data=row.undo_data,
    )


def command(row: CommandRow) -> Command:
    return Command(
        command_id=row.command_id,
        host_id=row.host_id,
        action_id=row.action_id,
        kind=row.kind,
        action_type=row.action_type,
        target=ActionTarget.model_validate(row.target),
        undo_data=row.undo_data,
        created_at=row.created_at,
        expires_at=row.expires_at,
        status=row.status,
    )


def feedback(row: FeedbackRow) -> Feedback:
    return Feedback(
        feedback_id=row.feedback_id,
        incident_id=row.incident_id,
        kind=row.kind,
        allow_kind=row.allow_kind,
        allow_value=row.allow_value,
        note=row.note,
        created_at=row.created_at,
    )

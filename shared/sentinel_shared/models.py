"""Core models from docs/06-contracts.md section 6.3 (Pydantic v2).

Every model forbids unknown fields (inbound validation, section 12) and serializes
datetimes as UTC ISO-8601 with milliseconds and `Z`. Optional fields are emitted as
`null`, never omitted.
"""

import json
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
    field_validator,
    model_validator,
)

from .enums import (
    ActionStatus,
    ActionType,
    CommandKind,
    CommandStatus,
    EdgeType,
    EventSource,
    EventType,
    FindingType,
    HostStatus,
    IncidentStatus,
    NodeType,
    ReportMode,
    Severity,
    StepKind,
    Verdict,
)
from .timeutil import format_ts, to_utc

RAW_MAX_BYTES = 4096
STEP_TITLE_MAX = 80
STEP_CONTENT_MAX = 1500

UtcDatetime = Annotated[
    AwareDatetime,
    AfterValidator(to_utc),
    PlainSerializer(format_ts, return_type=str, when_used="json"),
]
Confidence = Annotated[float, Field(ge=0.0, le=1.0)]


def _truncate(limit: int):
    def inner(value: Any) -> Any:
        if isinstance(value, str) and len(value) > limit:
            return value[: limit - 1] + "…"
        return value

    return BeforeValidator(inner)


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid", use_enum_values=False)


# --- Events and alerts -------------------------------------------------------------


class NormalizedEvent(ContractModel):
    event_id: str
    host_id: str
    ts: UtcDatetime
    source: EventSource
    source_event_id: int
    record_id: int
    event_type: EventType
    process_guid: str | None = None
    pid: int | None = None
    image: str | None = None
    command_line: str | None = None
    user: str | None = None
    integrity_level: str | None = None
    parent_process_guid: str | None = None
    parent_pid: int | None = None
    parent_image: str | None = None
    parent_command_line: str | None = None
    target_path: str | None = None
    registry_value: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    dst_hostname: str | None = None
    protocol: str | None = None
    dns_query: str | None = None
    dns_results: str | None = None
    sha256: str | None = None
    tags: list[str] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)

    @field_validator("raw")
    @classmethod
    def _raw_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(json.dumps(value, default=str).encode("utf-8")) > RAW_MAX_BYTES:
            raise ValueError(f"raw exceeds {RAW_MAX_BYTES} bytes serialized")
        return value


class Alert(ContractModel):
    alert_id: str
    host_id: str
    rule_id: str
    rule_name: str
    severity: Severity
    ts: UtcDatetime
    title: str
    description: str
    mitre: list[str] = Field(default_factory=list)
    trigger_event_ids: list[str] = Field(min_length=1)
    process_guid: str | None = None
    incident_id: str | None = None


# --- Hosts and incidents -----------------------------------------------------------


class Host(ContractModel):
    host_id: str
    hostname: str
    label: str
    os_version: str
    ip: str
    agent_version: str
    first_seen: UtcDatetime
    last_seen: UtcDatetime
    status: HostStatus
    open_incidents: int = 0
    max_severity: Severity | None = None


class Incident(ContractModel):
    incident_id: str
    number: str
    host_id: str
    host_label: str
    title: str
    severity: Severity
    status: IncidentStatus
    verdict: Verdict | None = None
    confidence: Confidence | None = None
    summary: str | None = None
    primary_process_guid: str | None = None
    alert_count: int
    first_seen: UtcDatetime
    last_seen: UtcDatetime
    created_at: UtcDatetime
    updated_at: UtcDatetime
    report_id: str | None = None


class InvestigationStep(ContractModel):
    step_id: str
    incident_id: str
    seq: int = Field(ge=1)
    ts: UtcDatetime
    kind: StepKind
    title: Annotated[str, _truncate(STEP_TITLE_MAX)] = Field(max_length=STEP_TITLE_MAX)
    content: Annotated[str, _truncate(STEP_CONTENT_MAX)] = Field(max_length=STEP_CONTENT_MAX)
    data: dict[str, Any] = Field(default_factory=dict)


# --- Actions and commands ----------------------------------------------------------

TargetKind = Literal["process", "connection", "file", "registry"]


class ActionTarget(ContractModel):
    kind: TargetKind
    pid: int | None = None
    process_guid: str | None = None
    image: str | None = None
    ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    path: str | None = None
    sha256: str | None = None
    registry_key: str | None = None
    value_name: str | None = None

    @model_validator(mode="after")
    def _fields_for_kind(self) -> "ActionTarget":
        missing: list[str] = []
        if self.kind == "process" and not (self.process_guid or self.pid is not None):
            missing.append("process_guid or pid")
        elif self.kind == "connection" and not self.ip:
            missing.append("ip")
        elif self.kind == "file" and not self.path:
            missing.append("path")
        elif self.kind == "registry":
            if not self.registry_key:
                missing.append("registry_key")
            if self.value_name is None:
                missing.append("value_name")
        if missing:
            raise ValueError(f"target kind {self.kind!r} requires {', '.join(missing)}")
        return self


class ProposedAction(ContractModel):
    action_type: ActionType
    target: ActionTarget
    reason: str
    risk: str
    reversible: bool
    evidence_event_ids: list[str] = Field(default_factory=list)


class Action(ContractModel):
    action_id: str
    incident_id: str
    host_id: str
    action_type: ActionType
    target: ActionTarget
    reason: str
    risk: str
    reversible: bool
    evidence_event_ids: list[str] = Field(default_factory=list)
    status: ActionStatus
    created_at: UtcDatetime
    decided_at: UtcDatetime | None = None
    decided_by: str | None = None
    executed_at: UtcDatetime | None = None
    result_message: str | None = None
    undo_data: dict[str, Any] | None = None


class Command(ContractModel):
    command_id: str
    host_id: str
    action_id: str
    kind: CommandKind
    action_type: ActionType
    target: ActionTarget
    undo_data: dict[str, Any] | None = None
    created_at: UtcDatetime
    expires_at: UtcDatetime
    status: CommandStatus


class CommandResult(ContractModel):
    command_id: str
    success: bool
    message: str
    undo_data: dict[str, Any] | None = None
    executed_at: UtcDatetime


# --- Report ------------------------------------------------------------------------


class ReportTimelineItem(ContractModel):
    ts: UtcDatetime
    event_id: str
    description: str


class Finding(ContractModel):
    finding_id: str
    claim: str
    type: FindingType
    evidence_event_ids: list[str] = Field(min_length=1)
    mitre: list[str] = Field(default_factory=list)


class ProcessRef(ContractModel):
    process_guid: str | None = None
    pid: int | None = None
    image: str | None = None


class AffectedAssets(ContractModel):
    hosts: list[str] = Field(default_factory=list)
    processes: list[ProcessRef] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    registry: list[str] = Field(default_factory=list)
    accounts: list[str] = Field(default_factory=list)


class AlternativeExplanation(ContractModel):
    explanation: str
    assessment: str
    evidence_event_ids: list[str] = Field(default_factory=list)


class Verification(ContractModel):
    performed: bool
    agrees: bool | None = None
    issues: list[str] = Field(default_factory=list)
    confidence_before: Confidence | None = None
    confidence_after: Confidence | None = None


class Usage(ContractModel):
    input_tokens: int = 0
    output_tokens: int = 0
    llm_calls: int = 0
    duration_s: float = 0.0


class Report(ContractModel):
    report_id: str
    incident_id: str
    created_at: UtcDatetime
    mode: ReportMode
    model: str | None = None
    verdict: Verdict
    confidence: Confidence
    title: str
    executive_summary: str
    technical_summary: str
    timeline: list[ReportTimelineItem] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    affected_assets: AffectedAssets = Field(default_factory=AffectedAssets)
    alternative_explanations: list[AlternativeExplanation] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    recommended_actions: list[ProposedAction] = Field(default_factory=list)
    user_guidance: list[str] = Field(default_factory=list)
    verification: Verification = Field(default_factory=lambda: Verification(performed=False))
    validation_notes: list[str] = Field(default_factory=list)
    usage: Usage = Field(default_factory=Usage)


# --- Server-computed views ---------------------------------------------------------


class GraphNode(ContractModel):
    id: str
    type: NodeType
    label: str
    severity: Severity | None = None
    event_ids: list[str] = Field(default_factory=list)
    data: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(ContractModel):
    id: str
    source: str
    target: str
    type: EdgeType
    ts: UtcDatetime
    event_id: str


class IncidentGraph(ContractModel):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class TimelineEntry(ContractModel):
    ts: UtcDatetime
    event_id: str
    event_type: EventType
    summary: str
    severity: Severity | None = None
    rule_ids: list[str] = Field(default_factory=list)
    in_report: bool = False


# --- Feedback ----------------------------------------------------------------------

FeedbackKind = Literal["false_positive", "confirmed"]
AllowKind = Literal["image", "ip", "path"]


class Feedback(ContractModel):
    feedback_id: str
    incident_id: str
    kind: FeedbackKind
    allow_kind: AllowKind | None = None
    allow_value: str | None = None
    note: str | None = None
    created_at: UtcDatetime


# --- Fixture file shape (section 6.8) ------------------------------------------------


class Fixture(ContractModel):
    host: Host
    events: list[NormalizedEvent]
    alerts: list[Alert]


__all__ = [
    "Action",
    "ActionTarget",
    "AffectedAssets",
    "Alert",
    "AllowKind",
    "AlternativeExplanation",
    "Command",
    "CommandResult",
    "Confidence",
    "ContractModel",
    "Feedback",
    "FeedbackKind",
    "Finding",
    "Fixture",
    "GraphEdge",
    "GraphNode",
    "Host",
    "Incident",
    "IncidentGraph",
    "InvestigationStep",
    "NormalizedEvent",
    "ProcessRef",
    "ProposedAction",
    "Report",
    "ReportTimelineItem",
    "TargetKind",
    "TimelineEntry",
    "Usage",
    "UtcDatetime",
    "Verification",
]

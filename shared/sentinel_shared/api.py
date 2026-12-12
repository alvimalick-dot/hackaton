"""Request/response bodies for the REST API (6.4) and WebSocket messages (6.5)."""

from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from .enums import IncidentStatus, Severity, Verdict
from .models import (
    Action,
    Alert,
    AllowKind,
    Command,
    ContractModel,
    Feedback,
    FeedbackKind,
    Host,
    Incident,
    InvestigationStep,
    NormalizedEvent,
    TimelineEntry,
    UtcDatetime,
)

MAX_EVENTS_PER_BATCH = 500

T = TypeVar("T")


class Page(BaseModel, Generic[T]):
    model_config = ConfigDict(extra="forbid")

    items: list[T]
    total: int
    page: int
    page_size: int


class ErrorInfo(ContractModel):
    code: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class ErrorResponse(ContractModel):
    error: ErrorInfo


class OkResponse(ContractModel):
    ok: bool = True


# --- Agent-facing ------------------------------------------------------------------


class RegisterRequest(ContractModel):
    hostname: str = Field(min_length=1, max_length=255)
    label: str = Field(max_length=255)
    os_version: str = Field(max_length=255)
    ip: str = Field(max_length=64)
    agent_version: str = Field(max_length=64)


class RegisterResponse(ContractModel):
    host_id: str


class HeartbeatRequest(ContractModel):
    host_id: str
    ip: str = Field(max_length=64)


class HeartbeatResponse(ContractModel):
    ok: bool = True
    server_time: UtcDatetime


class EventBatchRequest(ContractModel):
    host_id: str
    events: list[NormalizedEvent] = Field(max_length=MAX_EVENTS_PER_BATCH)


class EventBatchResponse(ContractModel):
    accepted: int
    duplicates: int


class AlertBatchRequest(ContractModel):
    host_id: str
    alerts: list[Alert] = Field(max_length=MAX_EVENTS_PER_BATCH)


class AlertBatchResponse(ContractModel):
    accepted: int
    incident_ids: list[str]


class CommandsResponse(ContractModel):
    commands: list[Command]


class AllowlistResponse(ContractModel):
    items: list[Feedback]


# --- Dashboard-facing --------------------------------------------------------------


class HealthResponse(ContractModel):
    status: Literal["ok"] = "ok"
    llm_provider: str
    llm_available: bool
    db: str
    version: str


class OverviewResponse(ContractModel):
    hosts_total: int
    hosts_online: int
    incidents_open: int
    incidents_by_severity: dict[Severity, int]
    actions_pending: int
    mean_time_to_report_s: float | None = None
    recent_incidents: list[Incident]


class HostsResponse(ContractModel):
    items: list[Host]


class HostDetail(Host):
    recent_incidents: list[Incident] = Field(default_factory=list)


class IncidentDetail(Incident):
    alerts: list[Alert] = Field(default_factory=list)
    actions: list[Action] = Field(default_factory=list)


class StepsResponse(ContractModel):
    items: list[InvestigationStep]


class TimelineResponse(ContractModel):
    items: list[TimelineEntry]


class StatusUpdateRequest(ContractModel):
    status: IncidentStatus
    note: str | None = Field(default=None, max_length=2000)


class FeedbackRequest(ContractModel):
    kind: FeedbackKind
    allow_kind: AllowKind | None = None
    allow_value: str | None = Field(default=None, max_length=1024)
    note: str | None = Field(default=None, max_length=2000)


class ApproveRequest(ContractModel):
    decided_by: str = Field(min_length=1, max_length=255)


class RejectRequest(ContractModel):
    decided_by: str = Field(min_length=1, max_length=255)
    note: str | None = Field(default=None, max_length=2000)


class UndoRequest(ContractModel):
    decided_by: str = Field(min_length=1, max_length=255)


class LabRun(ContractModel):
    run_id: str
    started_at: UtcDatetime
    results: list[dict[str, Any]] = Field(default_factory=list)


class LabRunsResponse(ContractModel):
    items: list[LabRun]


class LoadFixtureResponse(ContractModel):
    ok: bool = True
    incident_ids: list[str]


# --- WebSocket (6.5) ---------------------------------------------------------------

WsType = Literal[
    "hello",
    "host.updated",
    "incident.created",
    "incident.updated",
    "investigation.step",
    "report.ready",
    "action.updated",
]


class WsMessage(ContractModel):
    type: WsType
    ts: UtcDatetime
    data: dict[str, Any]


class ReportReady(ContractModel):
    incident_id: str
    report_id: str
    verdict: Verdict
    confidence: float

"""Investigator interface from docs/08-investigator.md section 8.2.

The server implements `EvidenceStore` over its database; the investigator implements it
over fixture files. Both sides import these types so the interface cannot drift.
"""

from collections.abc import Callable
from datetime import datetime
from typing import Protocol

from pydantic import Field

from .enums import EventType
from .models import (
    Alert,
    ContractModel,
    Feedback,
    Host,
    Incident,
    InvestigationStep,
    NormalizedEvent,
    Report,
    UtcDatetime,
)


class IncidentBundle(ContractModel):
    """`get_incident` result: the incident with its alerts and host."""

    incident: Incident
    alerts: list[Alert]
    host: Host


class Baseline(ContractModel):
    first_seen: UtcDatetime | None = None
    run_count_7d: int = 0
    parents: dict[str, int] = Field(default_factory=dict)


class IpProfile(ContractModel):
    seen_count: int = 0
    first_seen: UtcDatetime | None = None
    processes: list[str] = Field(default_factory=list)


class InvestigatorSettings(ContractModel):
    provider: str = "none"
    model: str = "claude-opus-5-5"
    effort: str = "medium"
    max_tool_calls: int = 15
    timeout_s: int = 120
    lab_root: str = "C:\\SentinelLab"
    enable_verifier: bool = True


class EvidenceStore(Protocol):
    def get_incident(self, incident_id: str) -> IncidentBundle | None: ...

    def get_event(self, event_id: str) -> NormalizedEvent | None: ...

    def get_events(self, event_ids: list[str]) -> list[NormalizedEvent]: ...

    def get_process_tree(
        self, host_id: str, process_guid: str, up: int = 5, down: int = 3
    ) -> list[NormalizedEvent]: ...

    def get_process_activity(
        self,
        host_id: str,
        process_guid: str,
        event_types: list[EventType] | None = None,
        limit: int = 50,
    ) -> list[NormalizedEvent]: ...

    def search_events(
        self,
        host_id: str,
        start: datetime,
        end: datetime,
        event_type: EventType | None = None,
        image_contains: str | None = None,
        path_contains: str | None = None,
        dst_ip: str | None = None,
        limit: int = 50,
    ) -> list[NormalizedEvent]: ...

    def get_baseline(self, host_id: str, image: str) -> Baseline: ...

    def get_ip_profile(self, host_id: str, ip: str) -> IpProfile: ...

    def get_allowlist(self) -> list[Feedback]: ...

    def server_ip(self) -> str: ...


EmitFn = Callable[[InvestigationStep], None]
InvestigateFn = Callable[[str, EvidenceStore, EmitFn, InvestigatorSettings], Report]

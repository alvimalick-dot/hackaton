"""Investigator interfaces. Wire payloads follow docs/06-contracts.md."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol


class EvidenceStore(Protocol):
    def get_incident(self, incident_id: str) -> dict[str, Any]: ...

    def get_event(self, event_id: str) -> dict[str, Any] | None: ...

    def get_events(self, event_ids: list[str]) -> list[dict[str, Any]]: ...

    def get_process_tree(
        self, host_id: str, process_guid: str, up: int = 5, down: int = 3
    ) -> dict[str, list[dict[str, Any]]]: ...

    def get_process_activity(
        self,
        host_id: str,
        process_guid: str,
        event_types: list[str] | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]: ...

    def search_events(
        self,
        host_id: str,
        start: datetime,
        end: datetime,
        event_type: str | None = None,
        image_contains: str | None = None,
        path_contains: str | None = None,
        dst_ip: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]: ...

    def get_baseline(self, host_id: str, image: str) -> dict[str, Any]: ...

    def get_ip_profile(self, host_id: str, ip: str) -> dict[str, Any]: ...

    def get_allowlist(self) -> list[dict[str, Any]]: ...

    def server_ip(self) -> str: ...


class StepEmitter(Protocol):
    def __call__(self, step: dict[str, Any]) -> None: ...

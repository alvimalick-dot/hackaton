"""Bridge to `sentinel_investigator`, which works on plain contract-shaped dicts.

The server keeps typed models; this module converts at the boundary:
store results → JSON dicts, emitted step dicts → InvestigationStep, report dict → Report.
Both sides validate against docs/06-contracts.md, so a malformed report fails loudly here.
"""

import logging
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel
from sentinel_shared.models import InvestigationStep, Report
from sentinel_shared.store import InvestigateFn, InvestigatorSettings

from .store_adapter import DbEvidenceStore

log = logging.getLogger(__name__)

WINDOW_PAD = timedelta(minutes=10)


def _j(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, list):
        return [_j(v) for v in value]
    return value


class DictEvidenceStore:
    """EvidenceStore in the investigator's dict-based shape, over DbEvidenceStore."""

    def __init__(self, store: DbEvidenceStore, incident_id: str) -> None:
        self._store = store
        self._incident_id = incident_id

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        bundle = self._store.get_incident(incident_id)
        if bundle is None:
            raise KeyError(f"Incident not found: {incident_id}")
        return bundle.model_dump(mode="json")

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        return _j(self._store.get_event(event_id))

    def get_events(self, event_ids: list[str]) -> list[dict[str, Any]]:
        return _j(self._store.get_events(event_ids))

    def get_process_tree(
        self, host_id: str, process_guid: str, up: int = 5, down: int = 3
    ) -> dict[str, list[dict[str, Any]]]:
        starts = self._store.get_process_tree(host_id, process_guid, up, down)
        by_guid = {e.process_guid: e for e in starts}
        ancestors = []
        current = by_guid.get(process_guid)
        for _ in range(up):
            if current is None or not current.parent_process_guid:
                break
            current = by_guid.get(current.parent_process_guid)
            if current is not None:
                ancestors.append(current)
        ancestor_ids = {e.event_id for e in ancestors}
        descendants = [e for e in starts if e.event_id not in ancestor_ids]
        return {"ancestors": _j(list(reversed(ancestors))), "descendants": _j(descendants)}

    def get_process_activity(
        self,
        host_id: str,
        process_guid: str,
        event_types: list[str] | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        return _j(self._store.get_process_activity(host_id, process_guid, event_types, limit))  # type: ignore[arg-type]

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
    ) -> list[dict[str, Any]]:
        found = self._store.search_events(
            host_id,
            start,
            end,
            event_type,
            image_contains,
            path_contains,
            dst_ip,
            limit,  # type: ignore[arg-type]
        )
        return _j(found)

    def get_baseline(self, host_id: str, image: str) -> dict[str, Any]:
        return _j(self._store.get_baseline(host_id, image))

    def get_ip_profile(self, host_id: str, ip: str) -> dict[str, Any]:
        return _j(self._store.get_ip_profile(host_id, ip))

    def get_allowlist(self) -> list[dict[str, Any]]:
        return _j(self._store.get_allowlist())

    def server_ip(self) -> str:
        return self._store.server_ip()

    def incident_window(self) -> tuple[datetime, datetime]:
        bundle = self._store.get_incident(self._incident_id)
        if bundle is None:
            raise KeyError(self._incident_id)
        inc = bundle.incident
        return inc.first_seen - WINDOW_PAD, inc.last_seen + WINDOW_PAD


def wrap(investigate: Callable[..., Any], settings_cls: type) -> InvestigateFn:
    """Adapt the dict-based `investigate()` to the server's typed InvestigateFn."""

    def run(
        incident_id: str,
        store: DbEvidenceStore,  # type: ignore[override]
        emit: Callable[[InvestigationStep], None],
        settings: InvestigatorSettings,
    ) -> Report:
        def emit_dict(step: dict[str, Any]) -> None:
            emit(InvestigationStep.model_validate(step))

        their_settings = settings_cls(**settings.model_dump())
        raw = investigate(
            incident_id, DictEvidenceStore(store, incident_id), emit_dict, their_settings
        )
        return raw if isinstance(raw, Report) else Report.model_validate(raw)

    return run  # type: ignore[return-value]


def load() -> InvestigateFn | None:
    try:
        from sentinel_investigator import InvestigatorSettings as TheirSettings
        from sentinel_investigator import investigate
    except ImportError:
        return None
    log.info("using sentinel_investigator for investigations")
    return wrap(investigate, TheirSettings)

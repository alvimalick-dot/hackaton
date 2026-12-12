"""EvidenceStore backed by a contract-shaped JSON fixture."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any


def _dt(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class FixtureStore:
    def __init__(self, fixture_path: str | Path) -> None:
        payload = json.loads(Path(fixture_path).read_text(encoding="utf-8"))
        self.host = payload["host"]
        self.events = payload["events"]
        self.alerts = payload["alerts"]
        self._events = {event["event_id"]: event for event in self.events}
        self._incident_id = next(
            (alert.get("incident_id") for alert in self.alerts if alert.get("incident_id")),
            "inc_fixture",
        )

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        if incident_id != self._incident_id:
            raise KeyError(f"Incident not found: {incident_id}")
        alerts = [dict(alert, incident_id=incident_id) for alert in self.alerts]
        times = [_dt(event["ts"]) for event in self.events]
        primary = next(
            (alert.get("process_guid") for alert in alerts if alert.get("process_guid")), None
        )
        return {
            "incident": {
                "incident_id": incident_id,
                "number": "INC-0001",
                "host_id": self.host["host_id"],
                "host_label": self.host.get("label", self.host.get("hostname", "Host")),
                "title": "Suspicious endpoint activity",
                "severity": max(
                    (alert.get("severity", "info") for alert in alerts),
                    key=("info", "low", "medium", "high", "critical").index,
                ),
                "status": "investigating",
                "verdict": None,
                "confidence": None,
                "summary": None,
                "primary_process_guid": primary,
                "alert_count": len(alerts),
                "first_seen": min(times).isoformat().replace("+00:00", "Z"),
                "last_seen": max(times).isoformat().replace("+00:00", "Z"),
                "created_at": min(times).isoformat().replace("+00:00", "Z"),
                "updated_at": max(times).isoformat().replace("+00:00", "Z"),
                "report_id": None,
            },
            "alerts": alerts,
            "host": self.host,
        }

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        return self._events.get(event_id)

    def get_events(self, event_ids: list[str]) -> list[dict[str, Any]]:
        return [self._events[event_id] for event_id in event_ids if event_id in self._events]

    def get_process_tree(
        self, host_id: str, process_guid: str, up: int = 5, down: int = 3
    ) -> dict[str, list[dict[str, Any]]]:
        del host_id
        starts = {event.get("process_guid"): event for event in self.events
                  if event.get("event_type") == "process_start"}
        ancestors: list[dict[str, Any]] = []
        current = starts.get(process_guid)
        for _ in range(up):
            if not current or not current.get("parent_process_guid"):
                break
            current = starts.get(current["parent_process_guid"])
            if current:
                ancestors.append(current)
        descendants: list[dict[str, Any]] = []
        if starts.get(process_guid):
            descendants.append(starts[process_guid])
        frontier = {process_guid}
        for _ in range(down):
            children = [event for event in starts.values()
                        if event.get("parent_process_guid") in frontier]
            descendants.extend(children)
            frontier = {event.get("process_guid") for event in children}
            if not frontier:
                break
        return {"ancestors": list(reversed(ancestors)), "descendants": descendants}

    def get_process_activity(
        self,
        host_id: str,
        process_guid: str,
        event_types: list[str] | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        del host_id
        return [event for event in self.events
                if event.get("process_guid") == process_guid
                and (event_types is None or event.get("event_type") in event_types)][:limit]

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
        del host_id
        found = []
        for event in self.events:
            timestamp = _dt(event["ts"])
            if not start <= timestamp <= end:
                continue
            if event_type and event.get("event_type") != event_type:
                continue
            if image_contains and image_contains.casefold() not in str(event.get("image", "")).casefold():
                continue
            if path_contains and path_contains.casefold() not in str(event.get("target_path", "")).casefold():
                continue
            if dst_ip and dst_ip != event.get("dst_ip"):
                continue
            found.append(event)
        return found[:limit]

    def get_baseline(self, host_id: str, image: str) -> dict[str, Any]:
        del host_id
        matches = [event for event in self.events
                   if str(event.get("image", "")).casefold() == image.casefold()
                   and event.get("event_type") == "process_start"]
        parents: dict[str, int] = {}
        for event in matches:
            parent = event.get("parent_image")
            if parent:
                parents[parent] = parents.get(parent, 0) + 1
        return {
            "first_seen": min((event["ts"] for event in matches), default=None),
            "run_count_7d": len(matches),
            "parents": parents,
        }

    def get_ip_profile(self, host_id: str, ip: str) -> dict[str, Any]:
        del host_id
        matches = [event for event in self.events if event.get("dst_ip") == ip]
        return {
            "seen_count": len(matches),
            "first_seen": min((event["ts"] for event in matches), default=None),
            "processes": sorted({event.get("image") for event in matches if event.get("image")}),
        }

    def get_allowlist(self) -> list[dict[str, Any]]:
        return []

    def server_ip(self) -> str:
        return ""

    def incident_window(self) -> tuple[datetime, datetime]:
        times = [_dt(event["ts"]) for event in self.events]
        return min(times) - timedelta(minutes=10), max(times) + timedelta(minutes=10)

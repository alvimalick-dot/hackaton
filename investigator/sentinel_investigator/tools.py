"""Strict tool definitions and deterministic EvidenceStore handlers."""

from __future__ import annotations

import ipaddress
import json
from datetime import timedelta
from pathlib import PureWindowsPath
from typing import Any

from sentinel_investigator.fixture_store import _dt
from sentinel_investigator.render import render_evidence
from sentinel_investigator.types import EvidenceStore

_NULL = {"type": ["string", "null"]}
_EVENT_TYPES = [
    "process_start", "process_end", "network_connect", "dns_query", "file_create",
    "file_delete", "file_access", "registry_set",
]


def _obj(properties: dict[str, Any]) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": list(properties),
            "additionalProperties": False}


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {"name": "get_incident_overview", "description": "Get incident, host, alerts and trigger evidence.",
     "input_schema": _obj({})},
    {"name": "get_event", "description": "Read a specific event by its event ID.",
     "input_schema": _obj({"event_id": {"type": "string"}})},
    {"name": "get_process_tree", "description": "Get ancestors and descendants for a process.",
     "input_schema": _obj({"process_guid": {"type": "string"}})},
    {"name": "get_process_activity", "description": "Get activity attributed to a process.",
     "input_schema": _obj({"process_guid": {"type": "string"}, "event_types": {
         "type": ["array", "null"], "items": {"type": "string", "enum": _EVENT_TYPES}}})},
    {"name": "search_events", "description": "Search host events around this incident.",
     "input_schema": _obj({"event_type": _NULL, "image_contains": _NULL, "path_contains": _NULL,
                            "dst_ip": _NULL, "minutes_before": {"type": ["integer", "null"]},
                            "minutes_after": {"type": ["integer", "null"]}})},
    {"name": "get_baseline", "description": "Check how often an image has run on this host.",
     "input_schema": _obj({"image": {"type": "string"}})},
    {"name": "check_ip", "description": "Check IP scope, server status and observed activity.",
     "input_schema": _obj({"ip": {"type": "string"}})},
    {"name": "check_file", "description": "Check file path risk and observed events.",
     "input_schema": _obj({"path": {"type": "string"}})},
    {"name": "note_hypothesis", "description": "Record a changing or current hypothesis.",
     "input_schema": _obj({"hypothesis": {"type": "string"}, "confidence": {"type": "number"},
                            "supporting_event_ids": {"type": "array", "items": {"type": "string"}},
                            "open_questions": {"type": "array", "items": {"type": "string"}}})},
    {"name": "submit_report", "description": "Submit the structured incident report draft.",
     "input_schema": _obj({
         "verdict": {"type": "string", "enum": ["malicious", "suspicious", "benign", "inconclusive"]},
         "confidence": {"type": "number"}, "title": {"type": "string"},
         "executive_summary": {"type": "string"}, "technical_summary": {"type": "string"},
         "timeline": {"type": "array", "items": _obj({"ts": {"type": "string"},
             "event_id": {"type": "string"}, "description": {"type": "string"}})},
         "findings": {"type": "array", "items": _obj({"finding_id": {"type": "string"},
             "claim": {"type": "string"}, "type": {"type": "string", "enum": ["confirmed", "hypothesis"]},
             "evidence_event_ids": {"type": "array", "items": {"type": "string"}},
             "mitre": {"type": "array", "items": {"type": "string"}}})},
         "affected_assets": _obj({"hosts": {"type": "array", "items": {"type": "string"}},
             "processes": {"type": "array", "items": _obj({"process_guid": _NULL,
                 "pid": {"type": ["integer", "null"]}, "image": _NULL})},
             "files": {"type": "array", "items": {"type": "string"}},
             "ips": {"type": "array", "items": {"type": "string"}},
             "registry": {"type": "array", "items": {"type": "string"}},
             "accounts": {"type": "array", "items": {"type": "string"}}}),
         "alternative_explanations": {"type": "array", "items": _obj({"explanation": {"type": "string"},
             "assessment": {"type": "string"}, "evidence_event_ids": {"type": "array",
             "items": {"type": "string"}}})},
         "missing_evidence": {"type": "array", "items": {"type": "string"}},
         "recommended_actions": {"type": "array", "items": _obj({
             "action_type": {"type": "string", "enum": [
                 "kill_process", "block_connection", "quarantine_file", "remove_persistence"]},
             "target": _obj({"kind": {"type": "string",
                                      "enum": ["process", "connection", "file", "registry"]},
                             "pid": {"type": ["integer", "null"]}, "process_guid": _NULL,
                             "image": _NULL, "ip": _NULL, "port": {"type": ["integer", "null"]},
                             "path": _NULL, "sha256": _NULL, "registry_key": _NULL,
                             "value_name": _NULL}),
             "reason": {"type": "string"}, "risk": {"type": "string"},
             "reversible": {"type": "boolean"},
             "evidence_event_ids": {"type": "array", "items": {"type": "string"}}})},
         "user_guidance": {"type": "array", "items": {"type": "string"}},
     })},
]

for _tool in TOOL_DEFINITIONS:
    _tool["strict"] = True

TOOL_BY_NAME = {tool["name"]: tool for tool in TOOL_DEFINITIONS}


def _wrap(payload: Any) -> str:
    """JSON payloads that carry event or alert text are untrusted, too."""
    return f'<evidence untrusted="true">\n{json.dumps(payload, default=str)}\n</evidence>'


def _ids(events: list[dict[str, Any]]) -> list[str]:
    return [e["event_id"] for e in events if e.get("event_id")]


class ToolHandler:
    def __init__(self, incident_id: str, store: EvidenceStore, emit: Any) -> None:
        self.incident_id = incident_id
        self.store = store
        self.emit = emit
        self.incident_bundle = store.get_incident(incident_id)
        self.incident = self.incident_bundle.get("incident", self.incident_bundle)
        self.host_id = self.incident["host_id"]
        self._window = getattr(store, "incident_window", None)
        self.last_event_ids: list[str] = []

    def _bounds(self, before: int | None, after: int | None) -> tuple[Any, Any]:
        if self._window:
            start, end = self._window()
        else:
            center = _dt(self.incident["created_at"])
            start, end = center - timedelta(minutes=10), center + timedelta(minutes=10)
        return start - timedelta(minutes=before or 0), end + timedelta(minutes=after or 0)

    def handle(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        self.last_event_ids = []
        if name == "get_incident_overview":
            bundle = self.incident_bundle
            alerts = bundle.get("alerts", [])
            ids = [event_id for alert in alerts for event_id in alert.get("trigger_event_ids", [])]
            trigger = self.store.get_events(ids)
            self.last_event_ids = _ids(trigger)
            result = {"incident": self.incident, "host": bundle.get("host"), "alerts": alerts}
            return _wrap(result) + "\n" + render_evidence(trigger), False
        if name == "get_event":
            event = self.store.get_event(arguments["event_id"])
            if not event or event.get("host_id") != self.host_id:
                return "Event not found.", False
            self.last_event_ids = [event["event_id"]]
            return _wrap(event), False
        if name == "get_process_tree":
            tree = self.store.get_process_tree(self.host_id, arguments["process_guid"], up=5, down=3)
            ancestors, descendants = tree.get("ancestors", []), tree.get("descendants", [])
            self.last_event_ids = _ids(ancestors + descendants)
            text = ("Ancestors (oldest first):\n" + render_evidence(ancestors)
                    + "\nProcess and descendants:\n" + render_evidence(descendants))
            return text, False
        if name == "get_process_activity":
            events = self.store.get_process_activity(self.host_id, arguments["process_guid"],
                                                       arguments["event_types"], limit=50)
            self.last_event_ids = _ids(events)
            return render_evidence(events), False
        if name == "search_events":
            start, end = self._bounds(arguments["minutes_before"], arguments["minutes_after"])
            events = self.store.search_events(self.host_id, start, end,
                event_type=arguments["event_type"], image_contains=arguments["image_contains"],
                path_contains=arguments["path_contains"], dst_ip=arguments["dst_ip"], limit=50)
            self.last_event_ids = _ids(events)
            return render_evidence(events), False
        if name == "get_baseline":
            return json.dumps(self.store.get_baseline(self.host_id, arguments["image"]), default=str), False
        if name == "check_ip":
            address = ipaddress.ip_address(arguments["ip"])
            result = self.store.get_ip_profile(self.host_id, str(address))
            result = dict(result, scope=("loopback" if address.is_loopback else
                          "private" if address.is_private else "public"),
                          is_server=address.compressed == self.store.server_ip())
            return json.dumps(result, default=str), False
        if name == "check_file":
            path = arguments["path"]
            normalized = str(PureWindowsPath(path))
            low = normalized.casefold()
            canary = "\\sentinellab\\canary\\" in f"{low}\\"
            writable = any(part in low for part in ("\\users\\", "\\temp\\", "\\downloads\\", "\\appdata\\"))
            start, end = self._bounds(60, 60)
            events = self.store.search_events(self.host_id, start, end, path_contains=path, limit=50)
            self.last_event_ids = _ids(events)
            facts = json.dumps({"path": normalized, "is_canary": canary,
                                "is_user_writable": writable})
            return facts + "\n" + render_evidence(events), False
        if name == "note_hypothesis":
            content = arguments["hypothesis"]
            data = {key: arguments[key] for key in
                    ("confidence", "supporting_event_ids", "open_questions")}
            self.emit("hypothesis", "Working hypothesis", content, data)
            return "Hypothesis recorded.", False
        if name == "submit_report":
            return json.dumps(arguments), True
        raise ValueError(f"Unknown investigator tool: {name}")

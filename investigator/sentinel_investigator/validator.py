"""Deterministic citation and response action validation (8.7, contracts 6.6)."""

from __future__ import annotations

import ipaddress
import ntpath
import re
from datetime import timedelta
from typing import Any

from sentinel_investigator.fallback import SHELLS
from sentinel_investigator.fixture_store import _dt
from sentinel_investigator.types import EvidenceStore

ORDER = {"kill_process": 0, "block_connection": 1, "remove_persistence": 2,
         "quarantine_file": 3}
SERVER_PORT = 8000
PROTECTED_ROOTS = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\",
                   "c:\\programdata\\sentinel\\")
PROTECTED_PROCESSES = frozenset({
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe", "explorer.exe", "msmpeng.exe", "sysmon64.exe",
})
_RUN_KEY = re.compile(
    r"^(hkcu|hklm|hku\\[^\\]+)\\software\\microsoft\\windows\\currentversion\\(run|runonce)$")
_HIVES = (("hkey_current_user\\", "hkcu\\"), ("hkey_local_machine\\", "hklm\\"),
          ("hkey_users\\", "hku\\"))
TARGET_FIELDS = ("pid", "process_guid", "image", "ip", "port", "path", "sha256",
                 "registry_key", "value_name")


def _norm_path(path: Any) -> str:
    return ntpath.normpath(str(path or "")).casefold()


def _norm_reg(key: Any) -> str:
    k = str(key or "").strip().rstrip("\\").casefold()
    for long, short in _HIVES:
        if k.startswith(long):
            k = short + k[len(long):]
    return k


def _reg_suffix(key: Any) -> str:
    k = _norm_reg(key)
    i = k.find("\\software\\")
    return k[i:] if i >= 0 else k


def protected_process(image: Any) -> bool:
    name = ntpath.basename(str(image or "")).casefold()
    if name in PROTECTED_PROCESSES:
        return True
    return _norm_path(image).startswith("c:\\windows\\") and name not in SHELLS


def protected_path(path: Any) -> bool:
    norm = _norm_path(path)
    return any(norm.startswith(root) or norm + "\\" == root for root in PROTECTED_ROOTS)


def check_action(action: dict[str, Any], evidence: list[dict[str, Any]],
                 server_ip: str) -> str | None:
    """Return why the action breaks contracts 6.6, or None when it is valid."""
    action_type = action.get("action_type")
    target = action.get("target") or {}
    if action_type not in ORDER:
        return f"unknown action type {action_type!r}"
    if action_type == "kill_process":
        guid = target.get("process_guid")
        procs = [e for e in evidence if guid and e.get("process_guid") == guid]
        if not procs:
            return "process not in evidence"
        image = target.get("image") or next((e.get("image") for e in procs if e.get("image")), None)
        if not image:
            return "process image unknown"
        if protected_process(image):
            return f"{ntpath.basename(image)} is protected"
        return None
    if action_type == "block_connection":
        try:
            ip = ipaddress.ip_address(str(target.get("ip") or ""))
        except ValueError:
            return "invalid IP"
        if ip.is_loopback or ip.is_unspecified:
            return "loopback/unspecified IP"
        port = target.get("port")
        if port is not None and not (isinstance(port, int) and 1 <= port <= 65535):
            return "invalid port"
        if server_ip and str(ip) == server_ip and (port is None or port == SERVER_PORT):
            return "would block the SENTINEL server"
        if not any(e.get("event_type") == "network_connect" and e.get("dst_ip") == str(ip)
                   for e in evidence):
            return "IP not in a network_connect event"
        return None
    if action_type == "quarantine_file":
        path = target.get("path")
        if not path:
            return "missing path"
        if protected_path(path):
            return "protected folder"
        known = {_norm_path(p) for e in evidence for p in (e.get("image"), e.get("target_path")) if p}
        return None if _norm_path(path) in known else "path not in evidence"
    key, value = target.get("registry_key"), target.get("value_name")
    if not key or value is None:
        return "missing registry_key/value_name"
    if not _RUN_KEY.match(_norm_reg(key)):
        return "not a Run/RunOnce key"
    suffix = _reg_suffix(key)
    full = f"{suffix}\\{str(value).casefold()}"
    if not any(e.get("event_type") == "registry_set" and e.get("target_path")
               and _reg_suffix(e["target_path"]) in (suffix, full) for e in evidence):
        return "key not in a registry_set event"
    return None


def _allowlisted(target: dict[str, Any], allowlist: list[dict[str, Any]]) -> bool:
    values = {str(v).casefold() for v in target.values() if v is not None}
    for fb in allowlist:
        allow = str(fb.get("allow_value") or "").casefold()
        if allow and allow in values:
            return True
    return False


def validate_report(draft: dict[str, Any], incident_id: str, store: EvidenceStore) -> dict[str, Any]:
    bundle = store.get_incident(incident_id)
    incident = bundle.get("incident", bundle)
    host_id = incident["host_id"]
    start = _dt(incident["first_seen"]) - timedelta(minutes=15)
    end = _dt(incident["last_seen"]) + timedelta(minutes=15)

    cited: list[str] = []
    for finding in draft.get("findings", []):
        cited += finding.get("evidence_event_ids", [])
    for row in draft.get("timeline", []):
        cited.append(row.get("event_id", ""))
    for alt in draft.get("alternative_explanations", []):
        cited += alt.get("evidence_event_ids", [])
    for action in draft.get("recommended_actions", []):
        cited += action.get("evidence_event_ids", [])
    unique = list(dict.fromkeys(c for c in cited if c))
    loaded = {e["event_id"]: e for e in store.get_events(unique)}
    valid = {eid: e for eid, e in loaded.items()
             if e.get("host_id") == host_id and start <= _dt(e["ts"]) <= end}
    notes: list[str] = []

    findings = []
    for finding in draft.get("findings", []):
        ids = list(dict.fromkeys(e for e in finding.get("evidence_event_ids", []) if e in valid))
        if ids:
            findings.append(dict(finding, evidence_event_ids=ids))
        else:
            notes.append(f"Removed finding without valid evidence: {finding.get('claim', '')[:80]}")
    draft["findings"] = findings

    timeline = []
    for row in draft.get("timeline", []):
        ev = valid.get(row.get("event_id"))
        if ev:
            timeline.append(dict(row, ts=ev["ts"]))  # trust the event, not the model, for time
        else:
            notes.append(f"Removed timeline entry citing unknown event {row.get('event_id')}.")
    draft["timeline"] = sorted(timeline, key=lambda row: str(row["ts"]))
    for alt in draft.get("alternative_explanations", []):
        alt["evidence_event_ids"] = [e for e in alt.get("evidence_event_ids", []) if e in valid]

    allowlist = store.get_allowlist()
    server_ip = store.server_ip()
    evidence = list(valid.values())
    seen: set[tuple] = set()
    actions = []
    proposed = draft.get("recommended_actions", [])
    for action in proposed:
        target = {k: (action.get("target") or {}).get(k) for k in TARGET_FIELDS}
        target["kind"] = (action.get("target") or {}).get("kind")
        action = dict(action, target=target)
        ids = [e for e in action.get("evidence_event_ids", []) if e in valid]
        # Validate against everything the action and the report cite.
        reason = check_action(action, evidence, server_ip) if ids else "no valid evidence cited"
        if reason is None and _allowlisted(target, allowlist):
            reason = "target is allowlisted by admin feedback"
        key = (action.get("action_type"), tuple(sorted((k, str(v)) for k, v in target.items())))
        if reason:
            notes.append(f"Removed {action.get('action_type', 'unknown')} action: {reason}.")
        elif key in seen:
            notes.append(f"Merged duplicate {action['action_type']} action.")
        else:
            seen.add(key)
            actions.append(dict(action, evidence_event_ids=ids))
    actions.sort(key=lambda a: ORDER[a["action_type"]])
    draft["recommended_actions"] = actions

    draft["confidence"] = min(1.0, max(0.0, float(draft.get("confidence") or 0.0)))
    if draft.get("verdict") == "malicious" and not any(
            f.get("type") == "confirmed" for f in draft["findings"]):
        draft["verdict"] = "inconclusive"
        notes.append("Verdict lowered to inconclusive: no confirmed finding remained.")
    draft["validation_notes"] = list(draft.get("validation_notes", [])) + notes
    draft["validation_stats"] = {
        "citations": len(unique), "citations_valid": sum(1 for c in unique if c in valid),
        "actions": len(proposed), "actions_valid": len(actions)}
    return draft

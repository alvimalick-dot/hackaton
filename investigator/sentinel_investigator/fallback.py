"""Deterministic rules-only report generation (docs/08-investigator.md 8.8)."""

from __future__ import annotations

import ntpath
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sentinel_investigator.render import render_event
from sentinel_investigator.types import EvidenceStore

SHELLS = frozenset({"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                    "mshta.exe"})
USER_WRITABLE = ("\\downloads\\", "\\appdata\\local\\temp\\", "\\desktop\\", "\\users\\public\\")

RULE_PHRASES = {
    "R-001": "a command shell was started by a downloaded file or document",
    "R-002": "PowerShell ran with options commonly used to hide what it does",
    "R-003": "decoy secret files (passwords, cloud keys) were opened",
    "R-004": "a shell or downloaded program connected out over the network",
    "R-005": "a large number of files were changed very quickly, as ransomware does",
    "R-006": "a program added itself to Windows startup so it runs again after reboot",
    "R-007": "a program disguised as a document was run",
}
_SEVERITY = ("info", "low", "medium", "high", "critical")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _base(path: Any) -> str:
    return ntpath.basename(str(path or "")) or "unknown"


def is_shell(image: Any) -> bool:
    return _base(image).casefold() in SHELLS


def is_user_writable(path: Any) -> bool:
    low = str(path or "").casefold()
    return any(part in low for part in USER_WRITABLE)


def _process_tree(store: EvidenceStore, host_id: str, guids: list[str]) -> dict[str, dict]:
    """process_guid → its process_start event, for every alert process and its tree."""
    starts: dict[str, dict] = {}
    for guid in guids:
        tree = store.get_process_tree(host_id, guid, up=5, down=3)
        rows = tree.values() if isinstance(tree, dict) else [tree]
        for row in rows:
            for event in row:
                if event.get("event_type") == "process_start" and event.get("process_guid"):
                    starts.setdefault(event["process_guid"], event)
    return starts


def _depth(guid: str, starts: dict[str, dict]) -> int:
    depth, seen = 0, set()
    current = starts.get(guid)
    while current and current.get("parent_process_guid") in starts and guid not in seen:
        seen.add(guid)
        guid = current["parent_process_guid"]
        current = starts.get(guid)
        depth += 1
    return depth


def _root_process(starts: dict[str, dict], predicate: Any) -> dict | None:
    candidates = [e for e in starts.values() if predicate(e.get("image"))]
    if not candidates:
        return None
    return min(candidates, key=lambda e: (_depth(e["process_guid"], starts), e["ts"]))


def _split_run_value(target_path: str) -> tuple[str, str] | None:
    key, _, value = target_path.rpartition("\\")
    if not key or "\\currentversion\\run" not in key.casefold():
        return None
    return key, value


def build_actions(alerts: list[dict], events: list[dict], starts: dict[str, dict]) -> list[dict]:
    actions: list[dict] = []

    kill = _root_process(starts, lambda img: is_shell(img) or is_user_writable(img))
    if kill:
        name = _base(kill["image"])
        actions.append({
            "action_type": "kill_process",
            "target": {"kind": "process", "pid": kill.get("pid"),
                       "process_guid": kill["process_guid"], "image": kill["image"]},
            "reason": f"{name} is the earliest suspicious process in the chain; stopping it also "
                      "stops the processes it started.",
            "risk": f"Any unsaved work in {name} or its child processes is lost. Low risk: it is "
                    "not a normal business application.",
            "reversible": False,
            "evidence_event_ids": [kill["event_id"]],
        })

    seen_ips: set[tuple[str, Any]] = set()
    by_id = {e["event_id"]: e for e in events}
    for alert in alerts:
        if alert.get("rule_id") != "R-004":
            continue
        for eid in alert.get("trigger_event_ids", []):
            ev = by_id.get(eid)
            if not ev or not ev.get("dst_ip") or (ev["dst_ip"], ev.get("dst_port")) in seen_ips:
                continue
            seen_ips.add((ev["dst_ip"], ev.get("dst_port")))
            port = ev.get("dst_port")
            where = f"{ev['dst_ip']}:{port}" if port else ev["dst_ip"]
            actions.append({
                "action_type": "block_connection",
                "target": {"kind": "connection", "ip": ev["dst_ip"], "port": port},
                "reason": f"{_base(ev.get('image'))} sent data to {where}; blocking stops further "
                          "contact with this address.",
                "risk": f"Legitimate services on {where} (if any) become unreachable from this PC. "
                        "Existing connections are not cut; new ones are blocked.",
                "reversible": True,
                "evidence_event_ids": [eid],
            })

    for alert in alerts:
        if alert.get("rule_id") != "R-006":
            continue
        for eid in alert.get("trigger_event_ids", []):
            ev = by_id.get(eid)
            split = _split_run_value(str(ev.get("target_path") or "")) if ev else None
            if not split:
                continue
            key, value = split
            actions.append({
                "action_type": "remove_persistence",
                "target": {"kind": "registry", "registry_key": key, "value_name": value},
                "reason": f"The startup entry '{value}' would relaunch the program at every login.",
                "risk": "If this entry belongs to legitimate software, that software stops starting "
                        "automatically. The value is saved and can be restored with Undo.",
                "reversible": True,
                "evidence_event_ids": [eid],
            })

    root = _root_process(starts, is_user_writable)
    if root:
        name = _base(root["image"])
        actions.append({
            "action_type": "quarantine_file",
            "target": {"kind": "file", "path": root["image"], "sha256": root.get("sha256")},
            "reason": f"{name} started the suspicious activity from a user-writable folder; "
                      "quarantine prevents it from being run again.",
            "risk": f"If {name} is a genuine program it can no longer be opened until restored. "
                    "Kill the process first if the file is in use.",
            "reversible": True,
            "evidence_event_ids": [root["event_id"]],
        })
    return actions


def _guidance(alerts: list[dict], events: list[dict]) -> list[str]:
    rules = {a.get("rule_id") for a in alerts}
    tips: list[str] = []
    canaries = sorted({_base(e.get("target_path")) for e in events
                       if e.get("event_type") == "file_access" and e.get("target_path")})
    if "R-003" in rules:
        names = ", ".join(canaries) or "the files that were opened"
        tips.append(f"Treat the secrets in {names} as stolen: change those passwords and rotate any "
                    "cloud or bank keys stored on this PC.")
    ips = sorted({e["dst_ip"] for e in events if e.get("dst_ip")})
    if "R-004" in rules and ips:
        tips.append(f"Check whether other company PCs contacted {', '.join(ips)}.")
    if "R-006" in rules:
        tips.append("After removing the startup entry, restart the PC and confirm it does not return.")
    if rules & {"R-001", "R-007"}:
        tips.append("Ask the user where the file came from (email, download) and warn colleagues "
                    "who may have received the same file.")
    tips.append("Approve the proposed actions only after reviewing the linked evidence.")
    return tips


def rules_only_report(incident_id: str, store: EvidenceStore) -> dict[str, Any]:
    bundle = store.get_incident(incident_id)
    incident = bundle.get("incident", bundle)
    alerts = bundle.get("alerts", [])
    host_id = incident["host_id"]
    host_label = incident.get("host_label", host_id)
    trigger_ids = list(dict.fromkeys(
        event_id for alert in alerts for event_id in alert.get("trigger_event_ids", [])
    ))
    events = store.get_events(trigger_ids)
    known = {event["event_id"] for event in events}
    rules = {alert.get("rule_id") for alert in alerts}
    severe = any(alert.get("severity") in {"high", "critical"} for alert in alerts)
    exfil = bool(rules & {"R-003", "R-005"} and rules & {"R-001", "R-004"})
    verdict = "malicious" if exfil else "suspicious" if severe else "inconclusive"
    confidence = 0.6 if exfil else 0.4 if severe else 0.2

    findings = []
    for alert in alerts:
        ids = [eid for eid in alert.get("trigger_event_ids", []) if eid in known]
        if ids:
            findings.append({"finding_id": f"fnd_{uuid4().hex}",
                             "claim": alert.get("title", "Detection rule fired"),
                             "type": "confirmed", "evidence_event_ids": ids,
                             "mitre": alert.get("mitre", [])})

    guids = list(dict.fromkeys(a["process_guid"] for a in alerts if a.get("process_guid")))
    starts = _process_tree(store, host_id, guids)
    timeline_events = {e["event_id"]: e for e in events}
    for start in starts.values():
        timeline_events.setdefault(start["event_id"], start)
    timeline = sorted(({"ts": e["ts"], "event_id": e["event_id"], "description": render_event(e)}
                       for e in timeline_events.values()), key=lambda row: row["ts"])

    processes = {}
    for event in list(starts.values()) + events:
        if event.get("process_guid") and event.get("image"):
            processes.setdefault(event["process_guid"], {
                "process_guid": event["process_guid"], "pid": event.get("pid"),
                "image": event["image"]})
    files = sorted({e["target_path"] for e in events
                    if e.get("target_path") and e.get("event_type") != "registry_set"})
    registry = sorted({e["target_path"] for e in events
                       if e.get("target_path") and e.get("event_type") == "registry_set"})
    ips = sorted({e["dst_ip"] for e in events if e.get("dst_ip")})
    accounts = sorted({e["user"] for e in list(starts.values()) + events if e.get("user")})

    actions = build_actions(alerts, events, starts)
    names = sorted(r for r in rules if r)
    phrases = [RULE_PHRASES[r] for r in names if r in RULE_PHRASES]
    happened = "; ".join(phrases) if phrases else "suspicious activity matched detection rules"
    risk = {"malicious": "This looks like a real attack.",
            "suspicious": "This may be an attack and needs review.",
            "inconclusive": "The evidence is not conclusive."}[verdict]
    summary = (f"On {host_label}, SENTINEL's detection rules found that {happened}. {risk} "
               f"{len(actions)} response action(s) are proposed and wait for your approval. "
               "This report was generated by rules only, without AI analysis.")
    top = max(alerts, key=lambda a: _SEVERITY.index(a.get("severity", "info")), default={})
    title = incident.get("title") or top.get("title") or "Suspicious endpoint activity"

    return {
        "report_id": f"rpt_{uuid4().hex}", "incident_id": incident_id, "created_at": _now(),
        "mode": "rules_only", "model": None, "verdict": verdict, "confidence": confidence,
        "title": title,
        "executive_summary": summary,
        "technical_summary": (f"Rules fired: {', '.join(names) or 'none'} across "
                              f"{len(processes)} process(es). Evidence: {len(events)} trigger "
                              f"event(s); process tree of {len(starts)} start event(s)."),
        "timeline": timeline, "findings": findings,
        "affected_assets": {"hosts": [host_id], "processes": list(processes.values()),
                            "files": files, "ips": ips, "registry": registry,
                            "accounts": accounts},
        "alternative_explanations": [], "missing_evidence": [
            "AI analysis was not performed; benign explanations were not tested."],
        "recommended_actions": actions,
        "user_guidance": _guidance(alerts, events),
        "verification": {"performed": False, "agrees": None, "issues": [],
                         "confidence_before": confidence, "confidence_after": confidence},
        "validation_notes": [],
        "usage": {"input_tokens": 0, "output_tokens": 0, "llm_calls": 0, "duration_s": 0.0},
    }

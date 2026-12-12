"""Detection rules R-001..R-007 with dedupe and allowlist (docs 7.6)."""

from __future__ import annotations

import ipaddress
import logging
import re
import threading
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sentinel_shared.enums import EventType, Severity
from sentinel_shared.ids import new_id
from sentinel_shared.models import Alert, Feedback, NormalizedEvent

from .paths import basename, is_under, is_user_writable, norm

logger = logging.getLogger(__name__)

SHELLS = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe"}
CANARY_SKIP_IMAGES = {"msmpeng.exe", "searchprotocolhost.exe", "searchindexer.exe"}

SUSPICIOUS_PS_OPTIONS = (
    "-windowstyle hidden",
    "-w hidden",
    "-enc",
    "-encodedcommand",
    "-executionpolicy bypass",
    "-ep bypass",
    "downloadstring",
    "iex ",
)

DISGUISED_RE = re.compile(r"\.(pdf|docx?|xlsx?|jpg|png|txt|zip)\.(exe|scr|com|bat|cmd)$")

DEDUPE_WINDOW = timedelta(minutes=5)
MASS_FILE_WINDOW = timedelta(seconds=30)
MASS_FILE_THRESHOLD = 50


@dataclass
class _Record:
    alert: Alert
    last_ts: datetime
    shipped: bool = False


@dataclass
class _FileWindow:
    events: deque[tuple[datetime, str]] = field(default_factory=deque)


class RuleEngine:
    def __init__(
        self,
        lab_root: str,
        server_ip: str | None = None,
        self_images: set[str] | None = None,
    ) -> None:
        self.lab_root = lab_root
        self.canary_root = lab_root.rstrip("\\/") + "\\canary"
        self.documents_root = lab_root.rstrip("\\/") + "\\documents"
        self.server_ip = server_ip
        self.self_images = {image.lower() for image in (self_images or set())}
        self._records: dict[tuple[str, str], _Record] = {}
        self._pending: dict[str, Alert] = {}
        self._file_windows: dict[str, _FileWindow] = {}
        self._allowed_images: set[str] = set()
        self._allowed_ips: set[str] = set()
        self._allowed_paths: set[str] = set()
        self._lock = threading.RLock()

    # -- allowlist ---------------------------------------------------------
    def update_allowlist(self, items: list[Feedback]) -> None:
        images: set[str] = set()
        ips: set[str] = set()
        paths: set[str] = set()
        for item in items:
            if not item.allow_value:
                continue
            if item.allow_kind == "image":
                images.add(basename(item.allow_value))
            elif item.allow_kind == "ip":
                ips.add(item.allow_value.strip().lower())
            elif item.allow_kind == "path":
                paths.add(norm(item.allow_value))
        with self._lock:
            self._allowed_images = images
            self._allowed_ips = ips
            self._allowed_paths = paths

    def _is_allowed(self, event: NormalizedEvent) -> bool:
        if basename(event.image) in self._allowed_images:
            return True
        if event.dst_ip and event.dst_ip.strip().lower() in self._allowed_ips:
            return True
        if event.target_path and norm(event.target_path) in self._allowed_paths:
            return True
        return False

    # -- public API --------------------------------------------------------
    def evaluate(self, event: NormalizedEvent) -> None:
        """Run every rule against one event, mutating tags and alert state."""
        with self._lock:
            if self._is_allowed(event):
                return
            self._rule_001(event)
            self._rule_002(event)
            self._rule_003(event)
            self._rule_004(event)
            self._rule_005(event)
            self._rule_006(event)
            self._rule_007(event)
            self._cleanup(event.ts)

    def drain_alerts(self) -> list[Alert]:
        """Return alerts that still need shipping and mark them shipped."""
        with self._lock:
            alerts = list(self._pending.values())
            shipped_ids = set(self._pending)
            self._pending.clear()
            for record in self._records.values():
                if record.alert.alert_id in shipped_ids:
                    record.shipped = True
            return alerts

    # -- internals ---------------------------------------------------------
    def _tag(self, event: NormalizedEvent, rule_id: str) -> None:
        if rule_id not in event.tags:
            event.tags.append(rule_id)

    def _emit(
        self,
        rule_id: str,
        rule_name: str,
        severity: Severity,
        event: NormalizedEvent,
        title: str,
        description: str,
        mitre: list[str],
        trigger_ids: list[str] | None = None,
        process_guid: str | None = None,
    ) -> None:
        key = (rule_id, process_guid or event.process_guid or event.image or event.event_id)
        now = event.ts
        record = self._records.get(key)
        trigger_ids = trigger_ids or [event.event_id]
        if record is not None and now - record.last_ts <= DEDUPE_WINDOW:
            record.last_ts = now
            if not record.shipped:
                for event_id in trigger_ids:
                    if event_id not in record.alert.trigger_event_ids:
                        record.alert.trigger_event_ids.append(event_id)
                self._pending[record.alert.alert_id] = record.alert
            return

        alert = Alert(
            alert_id=new_id("alr"),
            host_id=event.host_id,
            rule_id=rule_id,
            rule_name=rule_name,
            severity=severity,
            ts=event.ts,
            title=title,
            description=description,
            mitre=mitre,
            trigger_event_ids=list(trigger_ids),
            process_guid=process_guid if process_guid is not None else event.process_guid,
            incident_id=None,
        )
        self._records[key] = _Record(alert=alert, last_ts=now)
        self._pending[alert.alert_id] = alert
        logger.info("rule %s fired: %s", rule_id, title)

    def _rule_001(self, event: NormalizedEvent) -> None:
        if event.event_type != EventType.process_start:
            return
        if basename(event.image) not in SHELLS:
            return
        parent = event.parent_image
        if not (is_user_writable(parent) or basename(parent) in OFFICE):
            return
        self._tag(event, "R-001")
        self._emit(
            "R-001",
            "Shell launched by document/download",
            Severity.high,
            event,
            f"{basename(event.image)} launched by {basename(parent) or 'unknown parent'}",
            "A shell interpreter was started by a process running from a user-writable "
            "location or an office/document application.",
            ["T1059", "T1204.002"],
        )

    def _rule_002(self, event: NormalizedEvent) -> None:
        if event.event_type != EventType.process_start:
            return
        if basename(event.image) not in {"powershell.exe", "pwsh.exe"}:
            return
        cmd = (event.command_line or "").lower()
        if not any(option in cmd for option in SUSPICIOUS_PS_OPTIONS):
            return
        self._tag(event, "R-002")
        self._emit(
            "R-002",
            "Suspicious PowerShell options",
            Severity.medium,
            event,
            f"Suspicious PowerShell options in {basename(event.image)} command line",
            "PowerShell was launched with hidden-window, encoded, or "
            "execution-policy-bypass options.",
            ["T1059.001"],
        )

    def _rule_003(self, event: NormalizedEvent) -> None:
        if event.event_type != EventType.file_access:
            return
        if not is_under(event.target_path, self.canary_root):
            return
        image_name = basename(event.image)
        if image_name in CANARY_SKIP_IMAGES or image_name in self.self_images:
            return
        self._tag(event, "R-003")
        self._emit(
            "R-003",
            "Canary secret file accessed",
            Severity.critical,
            event,
            f"Canary file {basename(event.target_path)} opened by "
            f"{image_name or 'unknown process'}",
            "A process opened a bait file containing fake secrets, which indicates "
            "credential or data access.",
            ["T1552.001"],
        )

    def _rule_004(self, event: NormalizedEvent) -> None:
        if event.event_type != EventType.network_connect or not event.dst_ip:
            return
        if basename(event.image) not in SHELLS and not is_user_writable(event.image):
            return
        try:
            ip = ipaddress.ip_address(event.dst_ip)
        except ValueError:
            return
        if ip.is_loopback or ip.is_unspecified:
            return
        if self.server_ip and event.dst_ip == self.server_ip:
            return
        port = f":{event.dst_port}" if event.dst_port else ""
        self._tag(event, "R-004")
        self._emit(
            "R-004",
            "Shell or downloaded program contacted network",
            Severity.high,
            event,
            f"{basename(event.image)} connected to {event.dst_ip}{port}",
            "A command interpreter or program running from a user-writable location "
            "made an outbound network connection.",
            ["T1071.001"],
        )

    def _rule_005(self, event: NormalizedEvent) -> None:
        if event.event_type not in (EventType.file_create, EventType.file_delete):
            return
        path = event.target_path
        in_scope = is_under(path, self.documents_root) or (
            "\\users\\" in norm(path) and "\\documents\\" in norm(path)
        )
        if not in_scope:
            return
        key = event.process_guid or f"pid:{event.pid}"
        window = self._file_windows.setdefault(key, _FileWindow())
        window.events.append((event.ts, event.event_id))
        cutoff = event.ts - MASS_FILE_WINDOW
        while window.events and window.events[0][0] < cutoff:
            window.events.popleft()
        if len(window.events) < MASS_FILE_THRESHOLD:
            return
        trigger_ids = [event_id for _, event_id in window.events]
        self._tag(event, "R-005")
        self._emit(
            "R-005",
            "Mass file modification",
            Severity.critical,
            event,
            f"Mass file modification: {len(trigger_ids)} files changed in 30 seconds",
            "One process created or deleted a large number of files in a document "
            "folder in a short window, consistent with ransomware behaviour.",
            ["T1486"],
            trigger_ids=trigger_ids,
            process_guid=key,
        )

    def _rule_006(self, event: NormalizedEvent) -> None:
        if event.event_type != EventType.registry_set:
            return
        if "\\currentversion\\run" not in norm(event.target_path):
            return
        self._tag(event, "R-006")
        self._emit(
            "R-006",
            "Run-key persistence",
            Severity.high,
            event,
            f"Run-key persistence written: {event.target_path}",
            "A value was written under a Windows Run/RunOnce key, which makes a "
            "program start automatically at logon.",
            ["T1547.001"],
        )

    def _rule_007(self, event: NormalizedEvent) -> None:
        if event.event_type != EventType.process_start:
            return
        if not DISGUISED_RE.search(basename(event.image)):
            return
        self._tag(event, "R-007")
        self._emit(
            "R-007",
            "Disguised executable run",
            Severity.medium,
            event,
            f"Disguised executable {basename(event.image)} launched",
            "A file with a document-like double extension was executed, a common "
            "social-engineering disguise.",
            ["T1036.007"],
        )

    def _cleanup(self, now: datetime) -> None:
        stale = [
            key
            for key, record in self._records.items()
            if record.shipped and now - record.last_ts > DEDUPE_WINDOW
        ]
        for key in stale:
            self._records.pop(key, None)
        stale_windows = [
            key
            for key, window in self._file_windows.items()
            if not window.events or now - window.events[-1][0] > MASS_FILE_WINDOW
        ]
        for key in stale_windows:
            self._file_windows.pop(key, None)

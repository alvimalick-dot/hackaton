"""Convert raw Windows event XML into :class:`NormalizedEvent` (docs 7.5)."""

from __future__ import annotations

import json
import logging
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime

from sentinel_shared.enums import EventSource, EventType
from sentinel_shared.ids import new_id
from sentinel_shared.models import NormalizedEvent

from .paths import basename, is_directory_like
from .process_table import ProcessTable

logger = logging.getLogger(__name__)

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

SYSMON_CHANNEL = "sysmon"
SECURITY_CHANNEL = "security"

SYSMON_EVENT_TYPES: dict[int, EventType] = {
    1: EventType.process_start,
    3: EventType.network_connect,
    5: EventType.process_end,
    11: EventType.file_create,
    13: EventType.registry_set,
    22: EventType.dns_query,
    23: EventType.file_delete,
    26: EventType.file_delete,
}

_ISO_RE = re.compile(
    r"^(?P<base>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<frac>\d+))?"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})?$"
)


class NormalizeError(ValueError):
    pass


def parse_windows_time(value: str) -> datetime:
    """Parse Sysmon ``UtcTime`` or ``SystemTime`` into an aware UTC datetime."""
    text = (value or "").strip()
    match = _ISO_RE.match(text)
    if not match:
        raise NormalizeError(f"unrecognized timestamp: {value!r}")
    base = match.group("base").replace(" ", "T")
    frac = (match.group("frac") or "0")[:6].ljust(6, "0")
    tz = match.group("tz") or "Z"
    if tz == "Z":
        tz = "+00:00"
    elif ":" not in tz:
        tz = tz[:3] + ":" + tz[3:]
    dt = datetime.fromisoformat(f"{base}.{frac}{tz}")
    return dt.astimezone(UTC)


def _text(element: ET.Element, tag: str) -> str | None:
    child = element.find(f"{NS}{tag}")
    if child is None or child.text is None:
        return None
    return child.text.strip()


def _event_data(root: ET.Element) -> dict[str, str]:
    data: dict[str, str] = {}
    container = root.find(f"{NS}EventData")
    if container is None:
        return data
    for item in container.findall(f"{NS}Data"):
        name = item.get("Name")
        if name:
            data[name] = (item.text or "").strip()
    return data


def _system(root: ET.Element) -> tuple[int, int, str | None, str]:
    system = root.find(f"{NS}System")
    if system is None:
        raise NormalizeError("event has no System element")
    event_id = int(_text(system, "EventID") or "0")
    record_id = int(_text(system, "EventRecordID") or "0")
    created = system.find(f"{NS}TimeCreated")
    system_time = created.get("SystemTime") if created is not None else None
    provider = system.find(f"{NS}Provider")
    provider_name = provider.get("Name", "") if provider is not None else ""
    return event_id, record_id, system_time, provider_name


def _to_int(value: str | None, base: int = 10) -> int | None:
    if value is None or value == "":
        return None
    text = value.strip()
    try:
        if base == 16 or text.lower().startswith("0x"):
            return int(text, 16)
        return int(text)
    except ValueError:
        return None


def extract_sha256(hashes: str | None) -> str | None:
    if not hashes:
        return None
    for part in hashes.split(","):
        key, _, value = part.partition("=")
        if key.strip().upper() == "SHA256" and value.strip():
            return value.strip().lower()
    return None


def _truncate_raw(data: dict[str, str]) -> dict[str, str]:
    trimmed = {
        key: (value if isinstance(value, str) else str(value))[:1000]
        for key, value in data.items()
    }
    while True:
        try:
            size = len(json.dumps(trimmed, ensure_ascii=False).encode("utf-8"))
        except (TypeError, ValueError):
            trimmed = {k: str(v)[:1000] for k, v in trimmed.items()}
            size = len(json.dumps(trimmed, ensure_ascii=False).encode("utf-8"))
        if size <= 4096 or not trimmed:
            return trimmed
        trimmed.pop(next(reversed(trimmed)))


def _event_ts(data: dict[str, str], system_time: str | None) -> datetime:
    raw = data.get("UtcTime") or system_time
    if not raw:
        return datetime.now(UTC)
    return parse_windows_time(raw)


def parse(
    xml: str,
    host_id: str,
    channel: str | None = None,
    process_table: ProcessTable | None = None,
    self_images: set[str] | None = None,
) -> NormalizedEvent | None:
    """Parse one event XML string. Returns ``None`` for events we skip."""
    try:
        root = ET.fromstring(xml)
        event_id, record_id, system_time, provider = _system(root)
    except (ET.ParseError, NormalizeError) as exc:
        logger.warning("could not parse event xml: %s", exc)
        return None

    data = _event_data(root)
    source = _infer_source(channel, event_id, provider)

    if source == EventSource.security:
        return _parse_security(
            host_id, event_id, record_id, system_time, data, process_table, self_images
        )
    return _parse_sysmon(host_id, event_id, record_id, system_time, data)


def _infer_source(channel: str | None, event_id: int, provider: str) -> EventSource:
    if channel == SECURITY_CHANNEL:
        return EventSource.security
    if channel == SYSMON_CHANNEL:
        return EventSource.sysmon
    if event_id == 4663 or "Security" in provider:
        return EventSource.security
    return EventSource.sysmon


def _parse_sysmon(
    host_id: str,
    event_id: int,
    record_id: int,
    system_time: str | None,
    data: dict[str, str],
) -> NormalizedEvent | None:
    event_type = SYSMON_EVENT_TYPES.get(event_id)
    if event_type is None:
        return None

    if event_id == 3:
        initiated = data.get("Initiated")
        if initiated is not None and initiated.lower() not in {"true", "1"}:
            return None

    ts = _event_ts(data, system_time)
    fields: dict = {
        "process_guid": data.get("ProcessGuid") or None,
        "pid": _to_int(data.get("ProcessId")),
        "image": data.get("Image") or None,
    }

    if event_id == 1:
        fields.update(
            {
                "command_line": data.get("CommandLine") or None,
                "user": data.get("User") or None,
                "integrity_level": data.get("IntegrityLevel") or None,
                "parent_process_guid": data.get("ParentProcessGuid") or None,
                "parent_pid": _to_int(data.get("ParentProcessId")),
                "parent_image": data.get("ParentImage") or None,
                "parent_command_line": data.get("ParentCommandLine") or None,
                "sha256": extract_sha256(data.get("Hashes")),
            }
        )
    elif event_id in (11, 23, 26):
        fields["target_path"] = data.get("TargetFilename") or None
    elif event_id == 13:
        fields["target_path"] = data.get("TargetObject") or None
        fields["registry_value"] = data.get("Details") or None
    elif event_id == 22:
        fields["dns_query"] = data.get("QueryName") or None
        fields["dns_results"] = data.get("QueryResults") or None
        fields["user"] = data.get("User") or None
    elif event_id == 3:
        fields.update(
            {
                "user": data.get("User") or None,
                "protocol": data.get("Protocol") or None,
                "dst_ip": data.get("DestinationIp") or None,
                "dst_port": _to_int(data.get("DestinationPort")),
                "dst_hostname": data.get("DestinationHostname") or None,
            }
        )
    elif event_id == 5:
        pass

    return NormalizedEvent(
        event_id=new_id("evt"),
        host_id=host_id,
        ts=ts,
        source=EventSource.sysmon,
        source_event_id=event_id,
        record_id=record_id,
        event_type=event_type,
        tags=[],
        raw=_truncate_raw(data),
        **fields,
    )


def _parse_security(
    host_id: str,
    event_id: int,
    record_id: int,
    system_time: str | None,
    data: dict[str, str],
    process_table: ProcessTable | None,
    self_images: set[str] | None,
) -> NormalizedEvent | None:
    if event_id != 4663:
        return None

    target_path = data.get("ObjectName") or None
    image = data.get("ProcessName") or None
    if is_directory_like(target_path):
        return None
    if self_images and basename(image) in self_images:
        return None

    pid = _to_int(data.get("ProcessId"), base=16)
    domain = data.get("SubjectDomainName")
    account = data.get("SubjectUserName")
    user = f"{domain}\\{account}" if domain and account else (account or None)

    process_guid = process_table.lookup(pid, image) if process_table else None

    ts = (
        parse_windows_time(system_time)
        if system_time
        else datetime.now(UTC)
    )
    return NormalizedEvent(
        event_id=new_id("evt"),
        host_id=host_id,
        ts=ts,
        source=EventSource.security,
        source_event_id=4663,
        record_id=record_id,
        event_type=EventType.file_access,
        process_guid=process_guid,
        pid=pid,
        image=image,
        user=user,
        target_path=target_path,
        tags=[],
        raw=_truncate_raw(data),
    )

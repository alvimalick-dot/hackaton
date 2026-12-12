"""Tiny helper that builds Windows event XML for tests."""

from __future__ import annotations

from collections.abc import Mapping

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
SYSMON_PROVIDER = "Microsoft-Windows-Sysmon"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SECURITY_PROVIDER = "Microsoft-Windows-Security-Auditing"
SECURITY_CHANNEL = "Security"


def make_event(
    event_id: int,
    data: Mapping[str, str],
    *,
    record_id: int = 1,
    system_time: str = "2026-12-13T10:00:05.1234567Z",
    provider: str = SYSMON_PROVIDER,
    channel: str = SYSMON_CHANNEL,
) -> str:
    payload = "".join(
        f'<Data Name="{name}">{value}</Data>'
        for name, value in data.items()
        if value is not None
    )
    return (
        f'<Event xmlns="{NS}">'
        "<System>"
        f'<Provider Name="{provider}"/>'
        f"<EventID>{event_id}</EventID>"
        f'<TimeCreated SystemTime="{system_time}"/>'
        f"<EventRecordID>{record_id}</EventRecordID>"
        f"<Channel>{channel}</Channel>"
        "</System>"
        f"<EventData>{payload}</EventData>"
        "</Event>"
    )

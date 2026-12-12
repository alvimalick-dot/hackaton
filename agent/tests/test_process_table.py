from datetime import UTC, datetime, timedelta

from sentinel_shared.enums import EventSource, EventType
from sentinel_shared.ids import new_id
from sentinel_shared.models import NormalizedEvent

from sentinel_agent.process_table import ProcessTable


def make_event(event_type: EventType, *, pid: int, guid: str, image: str, offset: int = 0):
    return NormalizedEvent(
        event_id=new_id("evt"),
        host_id="host_test",
        ts=datetime(2026, 12, 13, 10, 0, tzinfo=UTC) + timedelta(seconds=offset),
        source=EventSource.sysmon,
        source_event_id=1,
        record_id=1,
        event_type=event_type,
        process_guid=guid,
        pid=pid,
        image=image,
    )


def test_start_lookup_and_image_mismatch() -> None:
    table = ProcessTable()
    table.update_from_event(
        make_event(EventType.process_start, pid=42, guid="{g-42}", image="C:\\a\\tool.exe")
    )

    assert table.lookup(42, "C:\\a\\tool.exe") == "{g-42}"
    assert table.lookup(42, "C:\\a\\other.exe") is None
    assert table.lookup(43) is None
    assert len(table) == 1


def test_process_end_expires_after_retention() -> None:
    table = ProcessTable(retention_s=60)
    table.update_from_event(
        make_event(EventType.process_start, pid=42, guid="{g-42}", image="C:\\a\\tool.exe")
    )
    table.update_from_event(
        make_event(EventType.process_end, pid=42, guid="{g-42}", image="C:\\a\\tool.exe", offset=1)
    )

    assert len(table) == 1
    table.cleanup(datetime.now(UTC) + timedelta(seconds=120))
    assert len(table) == 0

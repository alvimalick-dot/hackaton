import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sentinel_shared.enums import EventSource, EventType, Severity
from sentinel_shared.ids import new_id
from sentinel_shared.models import Feedback, NormalizedEvent

from sentinel_agent.rules import RuleEngine

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "scenario_invoice.json"
LAB_ROOT = "C:\\SentinelLab"
CANARY = "C:\\SentinelLab\\canary\\passwords.txt"


def load_fixture_events() -> tuple[str, list[NormalizedEvent]]:
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    host_id = data["host"]["host_id"]
    events = [NormalizedEvent.model_validate(item) for item in data["events"]]
    return host_id, events


def make_engine(server_ip: str | None = None) -> RuleEngine:
    return RuleEngine(LAB_ROOT, server_ip=server_ip, self_images={"python.exe"})


def event(event_type: EventType, ts: datetime, **fields) -> NormalizedEvent:
    base = {
        "event_id": new_id("evt"),
        "host_id": "host_test",
        "ts": ts,
        "source": EventSource.sysmon,
        "source_event_id": 0,
        "record_id": 1,
        "event_type": event_type,
        "tags": [],
        "raw": {},
    }
    base.update(fields)
    return NormalizedEvent(**base)


def test_fixture_fires_expected_rules() -> None:
    _, events = load_fixture_events()
    engine = make_engine()
    for item in events:
        engine.evaluate(item)

    alerts = engine.drain_alerts()
    by_rule = {alert.rule_id: alert for alert in alerts}

    assert set(by_rule) == {"R-001", "R-002", "R-003", "R-004", "R-007"}
    assert len(alerts) == 5
    assert by_rule["R-003"].severity == Severity.critical
    assert len(by_rule["R-003"].trigger_event_ids) == 2
    assert by_rule["R-004"].severity == Severity.high
    assert len(by_rule["R-004"].trigger_event_ids) == 2
    invoice = next(
        item for item in events if item.image and item.image.lower().endswith(".pdf.exe")
    )
    powershell = next(
        item
        for item in events
        if item.event_type == EventType.process_start
        and item.image
        and item.image.lower().endswith("powershell.exe")
    )
    assert "R-007" in invoice.tags
    assert "R-001" in powershell.tags
    assert "R-002" in powershell.tags
    assert engine.drain_alerts() == []


def test_dedupe_within_five_minutes() -> None:
    engine = make_engine()
    start = datetime(2026, 12, 13, 10, 0, tzinfo=UTC)
    guid = "{dedupe-0000-0000-0000-000000000001}"
    for offset in (0, 60):
        engine.evaluate(
            event(
                EventType.process_start,
                start + timedelta(seconds=offset),
                process_guid=guid,
                pid=100,
                image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                command_line="powershell.exe -enc AAAA",
            )
        )

    alerts = engine.drain_alerts()
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R-002"
    assert len(alerts[0].trigger_event_ids) == 2


def test_mass_file_modification_rule() -> None:
    engine = make_engine()
    start = datetime(2026, 12, 13, 10, 0, tzinfo=UTC)
    guid = "{mass-00000-0000-0000-000000000001}"
    for index in range(50):
        engine.evaluate(
            event(
                EventType.file_create,
                start + timedelta(milliseconds=100 * index),
                process_guid=guid,
                pid=200,
                image="C:\\Users\\sara\\Downloads\\enc.exe",
                target_path=f"C:\\SentinelLab\\documents\\file_{index}.enc",
            )
        )

    alerts = engine.drain_alerts()
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R-005"
    assert alerts[0].severity == Severity.critical
    assert len(alerts[0].trigger_event_ids) == 50


def test_run_key_persistence_rule() -> None:
    engine = make_engine()
    engine.evaluate(
        event(
            EventType.registry_set,
            datetime(2026, 12, 13, 10, 0, tzinfo=UTC),
            target_path="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
            registry_value="C:\\Users\\sara\\Downloads\\review.pdf.exe",
            pid=300,
        )
    )

    alerts = engine.drain_alerts()
    assert [alert.rule_id for alert in alerts] == ["R-006"]


def test_server_ip_is_excluded_from_r004() -> None:
    engine = make_engine(server_ip="192.168.43.50")
    item = event(
        EventType.network_connect,
        datetime(2026, 12, 13, 10, 0, tzinfo=UTC),
        image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        dst_ip="192.168.43.50",
        dst_port=9000,
    )
    engine.evaluate(item)

    assert "R-004" not in item.tags
    assert engine.drain_alerts() == []


def test_allowlist_suppresses_path_rule() -> None:
    engine = make_engine()
    feedback = Feedback(
        feedback_id=new_id("fb"),
        incident_id=new_id("inc"),
        kind="false_positive",
        allow_kind="path",
        allow_value=CANARY,
        note="known internal test file",
        created_at=datetime(2026, 12, 13, 9, 0, tzinfo=UTC),
    )
    engine.update_allowlist([feedback])

    item = event(
        EventType.file_access,
        datetime(2026, 12, 13, 10, 0, tzinfo=UTC),
        image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        target_path=CANARY,
        pid=5216,
    )
    engine.evaluate(item)

    assert item.tags == []
    assert engine.drain_alerts() == []

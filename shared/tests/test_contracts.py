import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from sentinel_shared import new_id
from sentinel_shared.api import EventBatchRequest, Page
from sentinel_shared.enums import Severity
from sentinel_shared.models import (
    ActionTarget,
    Fixture,
    Incident,
    InvestigationStep,
    NormalizedEvent,
)

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "scenario_invoice.json"


def load_fixture() -> Fixture:
    return Fixture.model_validate_json(FIXTURE.read_text(encoding="utf-8"))


def test_fixture_loads_through_models() -> None:
    fx = load_fixture()
    assert fx.host.label == "Sara-Finance-PC"
    assert len(fx.events) == 10
    assert {a.rule_id for a in fx.alerts} == {"R-001", "R-002", "R-003", "R-004", "R-007"}
    ids = {e.event_id for e in fx.events}
    for alert in fx.alerts:
        assert set(alert.trigger_event_ids) <= ids


def test_fixture_roundtrip_is_identical() -> None:
    raw = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert load_fixture().model_dump(mode="json") == raw


def test_timestamps_serialize_utc_millis_z() -> None:
    fx = load_fixture()
    ev = fx.events[0].model_copy(
        update={"ts": datetime(2026, 12, 13, 12, 0, 1, 5000, tzinfo=timezone(timedelta(hours=2)))}
    )
    assert ev.model_dump(mode="json")["ts"] == "2026-12-13T10:00:01.005Z"


def test_naive_datetime_rejected() -> None:
    data = load_fixture().events[0].model_dump(mode="json")
    data["ts"] = "2026-12-13T10:00:00"
    with pytest.raises(ValidationError):
        NormalizedEvent.model_validate(data)


def test_extra_fields_forbidden() -> None:
    data = load_fixture().events[0].model_dump(mode="json")
    data["evil"] = 1
    with pytest.raises(ValidationError):
        NormalizedEvent.model_validate(data)


def test_raw_size_limit() -> None:
    data = load_fixture().events[0].model_dump(mode="json")
    data["raw"] = {"x": "a" * 5000}
    with pytest.raises(ValidationError):
        NormalizedEvent.model_validate(data)


def test_batch_limit_500() -> None:
    ev = load_fixture().events[0].model_dump(mode="json")
    with pytest.raises(ValidationError):
        EventBatchRequest.model_validate({"host_id": "h", "events": [ev] * 501})


def test_nullable_fields_are_null_not_missing() -> None:
    now = datetime.now(UTC)
    inc = Incident(
        incident_id="inc_x",
        number="INC-0001",
        host_id="h",
        host_label="L",
        title="t",
        severity=Severity.high,
        status="new",
        alert_count=1,
        first_seen=now,
        last_seen=now,
        created_at=now,
        updated_at=now,
    )
    dumped = inc.model_dump(mode="json")
    assert dumped["verdict"] is None and "report_id" in dumped


def test_severity_order() -> None:
    assert Severity.info.rank == 0 and Severity.critical.rank == 4
    assert Severity.max(Severity.low, None, Severity.high) is Severity.high


def test_action_target_requires_kind_fields() -> None:
    with pytest.raises(ValidationError):
        ActionTarget(kind="connection")
    assert ActionTarget(kind="connection", ip="1.2.3.4", port=9000).port == 9000


def test_step_text_truncated() -> None:
    step = InvestigationStep(
        step_id="stp_x",
        incident_id="inc_x",
        seq=1,
        ts=datetime.now(UTC),
        kind="info",
        title="t" * 200,
        content="c" * 3000,
    )
    assert len(step.title) == 80 and len(step.content) == 1500


def test_new_id() -> None:
    i = new_id("evt")
    assert i.startswith("evt_") and len(i) == 36
    with pytest.raises(ValueError):
        new_id("nope")


def test_generic_page() -> None:
    p = Page[int](items=[1], total=1, page=1, page_size=25)
    assert p.model_dump() == {"items": [1], "total": 1, "page": 1, "page_size": 25}

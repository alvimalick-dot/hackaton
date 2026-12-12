import json
from datetime import UTC, datetime

import httpx
from sentinel_shared.api import RegisterRequest
from sentinel_shared.enums import EventSource, EventType
from sentinel_shared.models import NormalizedEvent

from sentinel_agent.api_client import ApiClient


def make_event() -> NormalizedEvent:
    return NormalizedEvent(
        event_id="evt_test",
        host_id="host_test",
        ts=datetime(2026, 12, 13, 10, 0, tzinfo=UTC),
        source=EventSource.sysmon,
        source_event_id=1,
        record_id=1,
        event_type=EventType.process_start,
        pid=42,
        image="C:\\Users\\sara\\Downloads\\review.pdf.exe",
    )


def make_client(handler) -> ApiClient:
    transport = httpx.MockTransport(handler)
    http = httpx.Client(
        base_url="http://server:8000",
        transport=transport,
        headers={"X-Sentinel-Agent-Token": "secret"},
    )
    return ApiClient("http://server:8000", "secret", client=http)


def test_agent_wire_contract() -> None:
    seen: dict[str, dict] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/agents/register":
            seen["register"] = json.loads(request.content)
            return httpx.Response(200, json={"host_id": "host_abc"})
        if path == "/events/batch":
            seen["events"] = json.loads(request.content)
            return httpx.Response(200, json={"accepted": 1, "duplicates": 0})
        if path == "/alerts":
            seen["alerts"] = json.loads(request.content)
            return httpx.Response(200, json={"accepted": 1, "incident_ids": ["inc_1"]})
        if path == "/agents/host_abc/commands":
            return httpx.Response(200, json={"commands": []})
        if path == "/agents/host_abc/allowlist":
            return httpx.Response(200, json={"items": []})
        return httpx.Response(404)

    client = make_client(handler)

    registered = client.register(
        RegisterRequest(
            hostname="SARA-FINANCE-PC",
            label="Sara-Finance-PC",
            os_version="Windows 11",
            ip="192.168.43.21",
            agent_version="0.1.0",
        )
    )
    assert registered.host_id == "host_abc"
    assert seen["register"]["hostname"] == "SARA-FINANCE-PC"

    response = client.send_events("host_abc", [make_event()])
    assert response.accepted == 1
    assert seen["events"]["events"][0]["event_type"] == "process_start"

    assert client.poll_commands("host_abc", wait=0) == []
    assert client.get_allowlist("host_abc") == []
    client.close()

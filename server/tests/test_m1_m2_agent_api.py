from tests.conftest import AGENT, fixture_data

REG = {
    "hostname": "PC-1",
    "label": "PC One",
    "os_version": "Win11",
    "ip": "10.0.0.5",
    "agent_version": "0.1.0",
}


def _register(client) -> str:
    return client.post("/api/v1/agents/register", json=REG, headers=AGENT).json()["host_id"]


def test_health(client) -> None:
    assert client.get("/api/v1/health").json() == {
        "status": "ok",
        "llm_provider": "none",
        "llm_available": False,
        "db": "ok",
        "version": "0.1.0",
    }


def test_agent_endpoints_require_token(client) -> None:
    calls = [
        ("post", "/api/v1/agents/register", REG),
        ("post", "/api/v1/agents/heartbeat", {"host_id": "h", "ip": "1.1.1.1"}),
        ("post", "/api/v1/events/batch", {"host_id": "h", "events": []}),
        ("post", "/api/v1/alerts", {"host_id": "h", "alerts": []}),
        ("get", "/api/v1/agents/h/commands?wait=0", None),
        ("post", "/api/v1/commands/c/result", {}),
        ("get", "/api/v1/agents/h/allowlist", None),
    ]
    for method, url, body in calls:
        for headers in ({}, {"X-Sentinel-Agent-Token": "wrong"}):
            r = client.request(method, url, json=body, headers=headers)
            assert r.status_code == 401, url
            assert r.json()["error"]["code"] == "unauthorized"


def test_empty_server_token_fails_closed(make_client) -> None:
    c = make_client(sentinel_agent_token="")
    r = c.post("/api/v1/agents/register", json=REG, headers={"X-Sentinel-Agent-Token": ""})
    assert r.status_code == 401


def test_register_same_hostname_same_id(client) -> None:
    a = _register(client)
    b = client.post("/api/v1/agents/register", json={**REG, "ip": "10.0.0.6"}, headers=AGENT)
    assert a.startswith("host_") and b.json()["host_id"] == a
    hb = client.post(
        "/api/v1/agents/heartbeat", json={"host_id": a, "ip": "10.0.0.7"}, headers=AGENT
    )
    assert hb.status_code == 200 and hb.json()["ok"] is True
    assert hb.json()["server_time"].endswith("Z")
    host = client.get("/api/v1/hosts").json()["items"][0]
    assert host["ip"] == "10.0.0.7" and host["status"] == "online"


def test_unknown_host_rejected(client) -> None:
    r = client.post(
        "/api/v1/agents/heartbeat", json={"host_id": "host_nope", "ip": "1.1.1.1"}, headers=AGENT
    )
    assert r.status_code == 404
    assert r.json() == {"error": {"code": "not_found", "message": "Host not found", "details": {}}}


def test_event_dedupe(client) -> None:
    host = _register(client)
    events = [dict(e, host_id=host) for e in fixture_data()["events"]]
    r1 = client.post(
        "/api/v1/events/batch", json={"host_id": host, "events": events}, headers=AGENT
    )
    assert r1.json() == {"accepted": 10, "duplicates": 0}
    # Same record IDs under new event IDs (e.g. agent restart) are still duplicates.
    again = [dict(e, event_id=e["event_id"] + "x") for e in events[:3]]
    r2 = client.post(
        "/api/v1/events/batch", json={"host_id": host, "events": events + again}, headers=AGENT
    )
    assert r2.json() == {"accepted": 0, "duplicates": 13}
    assert client.get(f"/api/v1/events/{events[0]['event_id']}").json() == events[0]


def test_event_batch_validation(client) -> None:
    host = _register(client)
    ev = dict(fixture_data()["events"][0], host_id=host)
    url = "/api/v1/events/batch"
    extra = client.post(url, json={"host_id": host, "events": [dict(ev, x=1)]}, headers=AGENT)
    assert extra.status_code == 422 and extra.json()["error"]["code"] == "validation_error"
    big = client.post(url, json={"host_id": host, "events": [ev] * 501}, headers=AGENT)
    assert big.status_code == 422
    other = dict(ev, host_id="host_other")
    mismatch = client.post(url, json={"host_id": host, "events": [other]}, headers=AGENT)
    assert mismatch.status_code == 422


def test_alert_resend_is_idempotent(client) -> None:
    host = _register(client)
    data = fixture_data()
    events = [dict(e, host_id=host) for e in data["events"]]
    client.post("/api/v1/events/batch", json={"host_id": host, "events": events}, headers=AGENT)
    body = {"host_id": host, "alerts": [dict(a, host_id=host) for a in data["alerts"]]}
    r1 = client.post("/api/v1/alerts", json=body, headers=AGENT).json()
    r2 = client.post("/api/v1/alerts", json=body, headers=AGENT).json()
    assert r1["accepted"] == 5 and r2["accepted"] == 0
    assert r1["incident_ids"] == r2["incident_ids"] and len(r1["incident_ids"]) == 1


def test_errors_use_contract_shape(client) -> None:
    r = client.get("/api/v1/incidents/inc_missing")
    assert r.status_code == 404 and set(r.json()["error"]) == {"code", "message", "details"}
    assert client.get("/api/v1/nope").json()["error"]["code"] == "not_found"

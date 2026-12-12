from tests.conftest import AGENT, load_fixture


def test_status_transitions(client) -> None:
    iid = load_fixture(client)
    url = f"/api/v1/incidents/{iid}/status"
    assert client.post(url, json={"status": "contained", "note": None}).status_code == 422
    ok = client.post(url, json={"status": "resolved", "note": "fixed"})
    assert ok.status_code == 200 and ok.json()["status"] == "resolved"
    assert client.post(url, json={"status": "false_positive"}).status_code == 409
    assert client.post(f"/api/v1/incidents/{iid}/investigate").status_code == 409
    steps = client.get(f"/api/v1/incidents/{iid}/steps").json()["items"]
    assert steps[-1]["kind"] == "info" and steps[-1]["content"] == "fixed"


def test_feedback_false_positive_feeds_allowlist(client) -> None:
    iid = load_fixture(client)
    host = client.get("/api/v1/hosts").json()["items"][0]["host_id"]
    url = f"/api/v1/incidents/{iid}/feedback"
    half = client.post(url, json={"kind": "false_positive", "allow_kind": "image"})
    assert half.status_code == 422
    fb = client.post(
        url,
        json={
            "kind": "false_positive",
            "allow_kind": "image",
            "allow_value": "C:\\Tools\\backup.exe",
            "note": "our backup tool",
        },
    ).json()
    assert fb["feedback_id"].startswith("fb_") and fb["created_at"].endswith("Z")
    assert client.get(f"/api/v1/incidents/{iid}").json()["status"] == "false_positive"
    allow = client.get(f"/api/v1/agents/{host}/allowlist", headers=AGENT).json()["items"]
    assert allow == [fb]
    assert client.post(url, json={"kind": "confirmed"}).status_code == 200


def test_overview_and_hosts(client) -> None:
    load_fixture(client)
    ov = client.get("/api/v1/overview").json()
    assert ov["hosts_total"] == 1 and ov["hosts_online"] == 1 and ov["incidents_open"] == 1
    assert ov["incidents_by_severity"] == {
        "info": 0,
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 1,
    }
    assert ov["actions_pending"] == 0 and ov["mean_time_to_report_s"] is None
    assert len(ov["recent_incidents"]) == 1
    host = client.get("/api/v1/hosts").json()["items"][0]
    assert host["open_incidents"] == 1 and host["max_severity"] == "critical"
    detail = client.get(f"/api/v1/hosts/{host['host_id']}").json()
    assert detail["label"] == "Sara-Finance-PC" and len(detail["recent_incidents"]) == 1
    assert client.get("/api/v1/hosts/host_nope").status_code == 404


def test_host_goes_offline(make_client) -> None:
    client = make_client(host_offline_after_s=0)
    load_fixture(client)
    assert client.get("/api/v1/hosts").json()["items"][0]["status"] == "offline"


def test_lab_runs(client) -> None:
    run = {
        "run_id": "run_1",
        "started_at": "2026-12-13T11:00:00.000Z",
        "results": [{"scenario": "S1", "detected": True}],
    }
    assert client.post("/api/v1/lab/runs", json=run).json() == run
    assert client.post("/api/v1/lab/runs", json=run).status_code == 409
    assert client.get("/api/v1/lab/runs").json() == {"items": [run]}


def test_dev_loader_only_in_dev(make_client) -> None:
    prod = make_client(sentinel_env="prod")
    assert prod.post("/api/v1/dev/load-fixture?name=scenario_invoice").status_code == 404
    dev = make_client()
    assert dev.post("/api/v1/dev/load-fixture?name=../x").status_code == 422
    assert dev.post("/api/v1/dev/load-fixture?name=missing").status_code == 404


def test_cors_restricted(make_client) -> None:
    c = make_client(sentinel_cors_origins="http://localhost:3000")
    ok = c.get("/api/v1/health", headers={"Origin": "http://localhost:3000"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:3000"
    evil = c.get("/api/v1/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in evil.headers


def test_openapi_lists_contract_paths(client) -> None:
    paths = set(client.get("/openapi.json").json()["paths"])
    inc = "/api/v1/incidents/{incident_id}"
    expected = {
        "/api/v1/agents/register",
        "/api/v1/agents/heartbeat",
        "/api/v1/events/batch",
        "/api/v1/alerts",
        "/api/v1/agents/{host_id}/commands",
        "/api/v1/commands/{command_id}/result",
        "/api/v1/agents/{host_id}/allowlist",
        "/api/v1/health",
        "/api/v1/overview",
        "/api/v1/hosts",
        "/api/v1/hosts/{host_id}",
        "/api/v1/incidents",
        inc,
        *(f"{inc}/{p}" for p in ("steps", "timeline", "graph", "events", "report")),
        *(f"{inc}/{p}" for p in ("investigate", "status", "feedback")),
        "/api/v1/actions/{action_id}/approve",
        "/api/v1/actions/{action_id}/reject",
        "/api/v1/actions/{action_id}/undo",
        "/api/v1/events/{event_id}",
        "/api/v1/lab/runs",
        "/api/v1/dev/load-fixture",
    }
    assert expected <= paths

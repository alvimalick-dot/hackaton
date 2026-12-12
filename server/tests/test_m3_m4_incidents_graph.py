from datetime import timedelta

from sentinel_shared.models import NormalizedEvent
from sentinel_shared.timeutil import format_ts, parse_ts

from sentinel_server.services.graph import build_graph
from tests.conftest import AGENT, INV_GUID, PS_GUID, fixture_data, load_fixture


def _host(client) -> str:
    return client.get("/api/v1/hosts").json()["items"][0]["host_id"]


def _alert(client, alert_id: str, ts_shift: timedelta) -> dict:
    a = dict(fixture_data()["alerts"][0], host_id=_host(client), alert_id=alert_id)
    a["ts"] = format_ts(parse_ts(a["ts"]) + ts_shift)
    return a


def _post_alert(client, alert: dict) -> list[str]:
    body = {"host_id": alert["host_id"], "alerts": [alert]}
    return client.post("/api/v1/alerts", json=body, headers=AGENT).json()["incident_ids"]


def test_fixture_makes_one_incident_with_five_alerts(client) -> None:
    iid = load_fixture(client)
    inc = client.get(f"/api/v1/incidents/{iid}").json()
    assert inc["number"] == "INC-0001"
    assert inc["alert_count"] == 5 and len(inc["alerts"]) == 5
    assert inc["severity"] == "critical" and inc["status"] == "new"
    assert inc["title"] == "Canary file passwords.txt opened by powershell.exe"
    assert inc["primary_process_guid"] == PS_GUID
    assert inc["host_label"] == "Sara-Finance-PC"
    assert inc["first_seen"] == "2026-12-13T10:00:00.000Z"
    assert inc["last_seen"] == "2026-12-13T10:00:06.000Z"
    assert inc["verdict"] is None and inc["report_id"] is None
    assert {a["incident_id"] for a in inc["alerts"]} == {iid}


def test_window_and_numbering(client) -> None:
    iid = load_fixture(client)
    later = _post_alert(client, _alert(client, "alr_later", timedelta(minutes=17)))
    assert later != [iid]
    page = client.get("/api/v1/incidents?sort=number").json()
    assert [i["number"] for i in page["items"]] == ["INC-0001", "INC-0002"]
    # Within the 10-minute window of the newest incident → joins it.
    assert _post_alert(client, _alert(client, "alr_later2", timedelta(minutes=25))) == later


def test_closed_incident_not_reused(client) -> None:
    iid = load_fixture(client)
    client.post(f"/api/v1/incidents/{iid}/status", json={"status": "resolved", "note": "ok"})
    assert _post_alert(client, _alert(client, "alr_after", timedelta(seconds=1))) != [iid]


def test_list_filters_pagination_and_sort(client) -> None:
    iid = load_fixture(client)
    page = client.get("/api/v1/incidents?page=1&page_size=25").json()
    assert page["total"] == 1 and page["page"] == 1 and page["page_size"] == 25
    total = lambda qs: client.get(f"/api/v1/incidents?{qs}").json()["total"]  # noqa: E731
    assert total("severity=critical") == 1 and total("severity=low") == 0
    assert total("status=new") == 1 and total("q=zzz") == 0
    assert total(f"host_id={_host(client)}") == 1
    assert client.get("/api/v1/incidents?q=canary").json()["items"][0]["incident_id"] == iid
    assert client.get("/api/v1/incidents?sort=-severity").status_code == 200
    assert client.get("/api/v1/incidents?sort=bogus").status_code == 422
    assert client.get("/api/v1/incidents?status=bogus").status_code == 422


def test_scope_events_exclude_benign_noise(client) -> None:
    iid = load_fixture(client)
    page = client.get(f"/api/v1/incidents/{iid}/events?page_size=100").json()
    images = {e["image"].rsplit("\\", 1)[-1] for e in page["items"]}
    assert page["total"] == 7
    assert "chrome.exe" not in images and "EXCEL.EXE" not in images
    net = client.get(f"/api/v1/incidents/{iid}/events?event_type=network_connect").json()
    assert net["total"] == 2


def test_graph_shows_attack_chain(client) -> None:
    iid = load_fixture(client)
    g = client.get(f"/api/v1/incidents/{iid}/graph").json()
    nodes = {n["id"]: n for n in g["nodes"]}
    edges = {(e["source"], e["target"], e["type"]) for e in g["edges"]}
    inv, ps = f"proc:{INV_GUID}", f"proc:{PS_GUID}"
    pw = "file:c:\\sentinellab\\canary\\passwords.txt"
    aws = "file:c:\\sentinellab\\canary\\aws_credentials.txt"
    ip = "ip:192.168.43.50"
    assert {inv, ps, pw, aws, ip} <= nodes.keys()
    assert (inv, ps, "spawned") in edges
    assert (ps, pw, "accessed") in edges and (ps, aws, "accessed") in edges
    assert (ps, ip, "connected") in edges
    assert sum(1 for e in g["edges"] if e["target"] == ip) == 1  # e06 + e07 merged
    assert len(nodes[ip]["event_ids"]) == 2
    assert nodes[ps]["label"] == "powershell.exe (4412)"
    assert nodes[ps]["severity"] == "critical" and nodes[pw]["severity"] == "critical"
    assert any(n["type"] == "host" for n in g["nodes"])
    assert not any("chrome" in n["label"].lower() for n in g["nodes"])


def test_graph_node_limit() -> None:
    base = fixture_data()["events"][6]  # e04 file_access
    events = [
        NormalizedEvent.model_validate(
            dict(base, event_id=f"evt_{i}", record_id=i, target_path=f"C:\\x\\f{i}.txt")
        )
        for i in range(300)
    ]
    assert len(build_graph("h", "H", events, [], limit=150).nodes) <= 150


def test_timeline(client) -> None:
    iid = load_fixture(client)
    items = client.get(f"/api/v1/incidents/{iid}/timeline").json()["items"]
    assert len(items) == 7
    assert [i["ts"] for i in items] == sorted(i["ts"] for i in items)
    summaries = [i["summary"] for i in items]
    assert "powershell.exe opened passwords.txt" in summaries
    assert "Invoice_2026_0412.pdf.exe started powershell.exe" in summaries
    assert "powershell.exe connected to 192.168.43.50:9000" in summaries
    canary = next(i for i in items if i["summary"].endswith("passwords.txt"))
    assert canary["severity"] == "critical" and canary["rule_ids"] == ["R-003"]
    assert all(i["in_report"] is False for i in items)

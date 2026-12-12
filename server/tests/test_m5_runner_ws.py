import json
import threading
from datetime import timedelta

from sentinel_shared.timeutil import parse_ts

from sentinel_server.store_adapter import DbEvidenceStore
from tests.conftest import PS_GUID, PS_IMAGE, fake_investigate, load_fixture, wait_for, wait_report


def test_fixture_to_report_with_steps_over_ws(make_client) -> None:
    client = make_client(sentinel_auto_investigate=True)
    with client.websocket_connect("/ws") as ws:
        hello = json.loads(ws.receive_text())
        assert hello["type"] == "hello" and hello["data"] == {"server_version": "0.1.0"}
        iid = load_fixture(client)
        seen: list[dict] = []
        while not seen or seen[-1]["type"] != "report.ready":
            msg = json.loads(ws.receive_text())
            assert msg["ts"].endswith("Z")
            seen.append(msg)
    types = [m["type"] for m in seen]
    assert "incident.created" in types and "host.updated" in types
    steps = [m["data"] for m in seen if m["type"] == "investigation.step"]
    assert [s["seq"] for s in steps] == [1, 2, 3, 4] and steps[0]["kind"] == "plan"
    ready = seen[-1]["data"]
    assert ready["incident_id"] == iid and ready["verdict"] == "malicious"

    report = wait_report(client, iid)
    assert report["mode"] == "rules_only"
    wait_for(lambda: client.get(f"/api/v1/incidents/{iid}").json()["status"] == "awaiting_approval")
    inc = client.get(f"/api/v1/incidents/{iid}").json()
    assert inc["title"] == "Credential theft attempt via fake invoice"
    assert inc["verdict"] == "malicious" and inc["confidence"] == 0.6
    assert inc["summary"].startswith("A fake invoice") and inc["report_id"] == report["report_id"]
    assert [a["action_type"] for a in inc["actions"]] == [
        "kill_process",
        "block_connection",
        "quarantine_file",
    ]
    assert {a["status"] for a in inc["actions"]} == {"proposed"}
    assert len(client.get(f"/api/v1/incidents/{iid}/steps").json()["items"]) == 4
    after = client.get(f"/api/v1/incidents/{iid}/steps?after_seq=2").json()["items"]
    assert [s["seq"] for s in after] == [3, 4]
    tl = client.get(f"/api/v1/incidents/{iid}/timeline").json()["items"]
    assert sum(i["in_report"] for i in tl) == 5
    ov = client.get("/api/v1/overview").json()
    assert ov["mean_time_to_report_s"] is not None and ov["actions_pending"] == 3


def test_report_404_until_ready(client) -> None:
    iid = load_fixture(client)
    r = client.get(f"/api/v1/incidents/{iid}/report")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_manual_rerun_conflict_and_appended_steps(make_client) -> None:
    gate = threading.Event()

    def slow(*args):
        gate.wait(5)
        return fake_investigate(*args)

    client = make_client(investigate_fn=slow)
    iid = load_fixture(client)
    assert client.post(f"/api/v1/incidents/{iid}/investigate").json() == {"ok": True}
    r = client.post(f"/api/v1/incidents/{iid}/investigate")
    assert r.status_code == 409 and r.json()["error"]["code"] == "conflict"
    gate.set()
    first = wait_report(client, iid)
    wait_for(lambda: client.post(f"/api/v1/incidents/{iid}/investigate").status_code == 200)
    wait_for(
        lambda: (
            client.get(f"/api/v1/incidents/{iid}/report").json()["report_id"] != first["report_id"]
        )
    )
    wait_for(lambda: len(client.get(f"/api/v1/incidents/{iid}/steps").json()["items"]) == 8)
    steps = client.get(f"/api/v1/incidents/{iid}/steps").json()["items"]
    assert [s["seq"] for s in steps] == list(range(1, 9))
    wait_for(
        lambda: (
            sum(
                a["status"] == "rejected"
                for a in client.get(f"/api/v1/incidents/{iid}").json()["actions"]
            )
            == 3
        )
    )
    acts = client.get(f"/api/v1/incidents/{iid}").json()["actions"]
    assert sum(a["status"] == "proposed" for a in acts) == 3  # old proposals superseded


def test_investigator_crash_emits_error_step(make_client) -> None:
    def boom(*args):
        raise ValueError("secret detail")

    client = make_client(investigate_fn=boom)
    iid = load_fixture(client)
    client.post(f"/api/v1/incidents/{iid}/investigate")
    wait_for(lambda: len(client.get(f"/api/v1/incidents/{iid}/steps").json()["items"]) == 1)
    step = client.get(f"/api/v1/incidents/{iid}/steps").json()["items"][0]
    assert step["kind"] == "error" and "secret detail" not in step["content"]


def test_store_adapter_queries(client) -> None:
    iid = load_fixture(client)
    ctx = client.app.state.ctx
    store = DbEvidenceStore(ctx.db, ctx.settings)
    bundle = store.get_incident(iid)
    host = bundle.host.host_id
    assert len(bundle.alerts) == 5 and store.get_incident("inc_x") is None
    tree = store.get_process_tree(host, PS_GUID)
    names = {e.image.rsplit("\\", 1)[-1] for e in tree}
    assert names == {"powershell.exe", "Invoice_2026_0412.pdf.exe"}
    assert len(store.get_process_activity(host, PS_GUID)) == 5
    t = parse_ts("2026-12-13T10:00:00.000Z")
    window = (t - timedelta(minutes=5), t + timedelta(minutes=5))
    assert len(store.search_events(host, *window, path_contains="canary")) == 2
    base = store.get_baseline(host, PS_IMAGE.upper())
    assert base.parents == {"C:\\Users\\sara\\Downloads\\Invoice_2026_0412.pdf.exe": 1}
    ipp = store.get_ip_profile(host, "192.168.43.50")
    assert ipp.seen_count == 2 and ipp.processes == [PS_IMAGE]
    assert store.server_ip() == "10.9.9.9"
    ids = [e.event_id for e in tree]
    assert [e.event_id for e in store.get_events(ids + ["evt_missing"])] == ids

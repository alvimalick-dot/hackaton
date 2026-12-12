import threading
import time

from sentinel_server.models_db import ActionRow
from tests.conftest import AGENT, action_by_type, load_fixture, wait_for, wait_report


def _ready(client) -> tuple[str, str, dict]:
    iid = load_fixture(client)
    client.post(f"/api/v1/incidents/{iid}/investigate")
    wait_report(client, iid)
    wait_for(lambda: client.get(f"/api/v1/incidents/{iid}").json()["status"] == "awaiting_approval")
    inc = client.get(f"/api/v1/incidents/{iid}").json()
    return iid, inc["host_id"], {a["action_type"]: a["action_id"] for a in inc["actions"]}


def _poll(client, host: str) -> list[dict]:
    r = client.get(f"/api/v1/agents/{host}/commands?wait=0", headers=AGENT)
    return r.json()["commands"]


def _result(client, cmd_id: str, success: bool = True, undo_data=None):
    body = {
        "command_id": cmd_id,
        "success": success,
        "message": "done",
        "undo_data": undo_data,
        "executed_at": "2026-12-13T10:01:00.000Z",
    }
    return client.post(f"/api/v1/commands/{cmd_id}/result", headers=AGENT, json=body)


def _decide(client, action_id: str, verb: str, **extra):
    return client.post(f"/api/v1/actions/{action_id}/{verb}", json={"decided_by": "admin", **extra})


def test_full_cycle_approve_execute_contain_undo(client) -> None:
    iid, host, acts = _ready(client)
    assert _poll(client, host) == []

    kill = _decide(client, acts["kill_process"], "approve").json()
    assert kill["status"] == "approved" and kill["decided_by"] == "admin"
    block = _decide(client, acts["block_connection"], "approve").json()
    assert block["status"] == "approved"

    cmds = _poll(client, host)
    assert [c["action_type"] for c in cmds] == ["kill_process", "block_connection"]
    assert all(c["kind"] == "execute" and c["status"] == "delivered" for c in cmds)
    assert _poll(client, host) == []  # delivered only once
    assert action_by_type(client, iid, "kill_process")["status"] == "sent"

    assert _result(client, cmds[0]["command_id"]).json() == {"ok": True}
    # block_connection still in flight → not contained yet
    assert client.get(f"/api/v1/incidents/{iid}").json()["status"] == "awaiting_approval"
    rule = {"rule_name": f"SENTINEL-{block['action_id']}"}
    _result(client, cmds[1]["command_id"], undo_data=rule)
    assert client.get(f"/api/v1/incidents/{iid}").json()["status"] == "contained"
    blocked = action_by_type(client, iid, "block_connection")
    assert blocked["status"] == "succeeded" and blocked["undo_data"] == rule
    assert blocked["executed_at"] == "2026-12-13T10:01:00.000Z"
    assert _result(client, cmds[1]["command_id"]).status_code == 409  # duplicate result

    assert _decide(client, kill["action_id"], "undo").status_code == 409  # not reversible
    assert _decide(client, block["action_id"], "undo").json()["status"] == "undo_requested"
    (undo_cmd,) = _poll(client, host)
    assert undo_cmd["kind"] == "undo" and undo_cmd["undo_data"] == rule
    _result(client, undo_cmd["command_id"])
    assert action_by_type(client, iid, "block_connection")["status"] == "undone"


def test_failed_result_and_reject(client) -> None:
    iid, host, acts = _ready(client)
    _decide(client, acts["quarantine_file"], "approve")
    (cmd,) = _poll(client, host)
    _result(client, cmd["command_id"], success=False)
    q = action_by_type(client, iid, "quarantine_file")
    assert q["status"] == "failed" and q["result_message"] == "done"
    r = _decide(client, acts["kill_process"], "reject", note="no")
    assert r.json()["status"] == "rejected"
    assert _decide(client, acts["kill_process"], "approve").status_code == 409
    assert client.get(f"/api/v1/incidents/{iid}").json()["status"] == "awaiting_approval"


def _tamper(client, action_id: str, target: dict) -> None:
    with client.app.state.ctx.db.session() as s:
        s.get(ActionRow, action_id).target = target


def _approve_status(client, action_id: str, target: dict) -> int:
    _tamper(client, action_id, target)
    r = _decide(client, action_id, "approve")
    if r.status_code == 422:
        assert r.json()["error"]["code"] == "invalid_action"
    return r.status_code


def test_tampered_targets_rejected_422(client) -> None:
    _, _, acts = _ready(client)
    explorer = "{5a1b2c3d-1111-6789-0000-000000000001}"
    for target in (
        {"kind": "process", "pid": 1, "process_guid": "{nope}", "image": "C:\\x.exe"},
        {"kind": "process", "process_guid": explorer, "image": "C:\\Windows\\explorer.exe"},
    ):
        assert _approve_status(client, acts["kill_process"], target) == 422, target
    for target in (
        {"kind": "connection", "ip": "127.0.0.1"},
        {"kind": "connection", "ip": "10.9.9.9"},
        {"kind": "connection", "ip": "8.8.8.8", "port": 53},
    ):
        assert _approve_status(client, acts["block_connection"], target) == 422, target
    target = {"kind": "file", "path": "C:\\Windows\\System32\\kernel32.dll"}
    assert _approve_status(client, acts["quarantine_file"], target) == 422


def test_command_expiry(make_client) -> None:
    client = make_client(command_ttl_s=0.3, expiry_interval_s=0.1)
    iid, host, acts = _ready(client)
    _decide(client, acts["kill_process"], "approve")
    wait_for(lambda: action_by_type(client, iid, "kill_process")["status"] == "failed")
    assert action_by_type(client, iid, "kill_process")["result_message"] == "agent did not respond"
    assert _poll(client, host) == []


def test_long_poll_returns_when_command_arrives(client) -> None:
    _, host, acts = _ready(client)
    out: dict = {}

    def poll() -> None:
        t = time.monotonic()
        url = f"/api/v1/agents/{host}/commands?wait=5"
        out["cmds"] = client.get(url, headers=AGENT).json()["commands"]
        out["dt"] = time.monotonic() - t

    th = threading.Thread(target=poll)
    th.start()
    time.sleep(0.6)
    _decide(client, acts["kill_process"], "approve")
    th.join(6)
    assert len(out["cmds"]) == 1 and out["dt"] < 3
    over = client.get(f"/api/v1/agents/{host}/commands?wait=11", headers=AGENT)
    assert over.status_code == 422

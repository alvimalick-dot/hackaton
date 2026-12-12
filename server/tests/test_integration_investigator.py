"""Server ↔ real sentinel_investigator (rules-only, no LLM). Skipped if not installed."""

import pytest

from sentinel_server.investigator_bridge import load
from tests.conftest import AGENT, load_fixture, wait_for, wait_report

pytestmark = pytest.mark.skipif(load() is None, reason="sentinel_investigator not installed")


def test_real_investigator_rules_only_end_to_end(make_client) -> None:
    client = make_client(investigate_fn=load())
    iid = load_fixture(client)
    client.post(f"/api/v1/incidents/{iid}/investigate")
    report = wait_report(client, iid)
    assert report["mode"] == "rules_only" and report["verdict"] == "malicious"
    assert report["incident_id"] == iid
    wait_for(lambda: client.get(f"/api/v1/incidents/{iid}").json()["status"] == "awaiting_approval")
    inc = client.get(f"/api/v1/incidents/{iid}").json()
    assert inc["report_id"] == report["report_id"]

    steps = client.get(f"/api/v1/incidents/{iid}/steps").json()["items"]
    kinds = [s["kind"] for s in steps]
    assert "validation" in kinds and kinds[-1] == "report" and "error" not in kinds

    event_ids = {
        e["event_id"]
        for e in client.get(f"/api/v1/incidents/{iid}/events?page_size=500").json()["items"]
    }
    for finding in report["findings"]:
        assert set(finding["evidence_event_ids"]) <= event_ids

    acts = inc["actions"]
    assert len(acts) == len(report["recommended_actions"]) == 3
    # Every action the investigator proposes must also pass the server's 6.6 re-check.
    for a in acts:
        r = client.post(f"/api/v1/actions/{a['action_id']}/approve", json={"decided_by": "t"})
        assert r.status_code == 200, (a["action_type"], a["target"], r.json())
    host = inc["host_id"]
    cmds = client.get(f"/api/v1/agents/{host}/commands?wait=0", headers=AGENT).json()["commands"]
    assert len(cmds) == len(acts)

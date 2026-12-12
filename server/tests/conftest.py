import json
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sentinel_shared.enums import EventType, ReportMode, StepKind, Verdict
from sentinel_shared.ids import new_id
from sentinel_shared.models import (
    ActionTarget,
    Finding,
    InvestigationStep,
    ProposedAction,
    Report,
    ReportTimelineItem,
)
from sentinel_shared.store import EvidenceStore, InvestigatorSettings
from sentinel_shared.timeutil import utcnow

from sentinel_server.config import Settings
from sentinel_server.main import create_app

TOKEN = "test-token-123"
AGENT = {"X-Sentinel-Agent-Token": TOKEN}
FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "scenario_invoice.json"
PS_GUID = "{5a1b2c3d-1111-6789-0000-000000000003}"
INV_GUID = "{5a1b2c3d-1111-6789-0000-000000000002}"
INV_IMAGE = "C:\\Users\\sara\\Downloads\\Invoice_2026_0412.pdf.exe"
PS_IMAGE = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def fixture_data() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def fake_investigate(
    incident_id: str,
    store: EvidenceStore,
    emit: Callable[[InvestigationStep], None],
    settings: InvestigatorSettings,
) -> Report:
    """Scripted investigator that reads through the real EvidenceStore."""
    seq = 0

    def step(kind: StepKind, title: str, data: dict | None = None) -> None:
        nonlocal seq
        seq += 1
        emit(
            InvestigationStep(
                step_id=new_id("stp"),
                incident_id=incident_id,
                seq=seq,
                ts=utcnow(),
                kind=kind,
                title=title,
                content=title,
                data=data or {},
            )
        )

    bundle = store.get_incident(incident_id)
    assert bundle is not None
    host = bundle.host.host_id
    step(StepKind.plan, "Plan: map the process tree")
    tree = store.get_process_tree(host, PS_GUID)
    step(StepKind.tool_result, f"tree has {len(tree)} processes")
    activity = store.get_process_activity(
        host, PS_GUID, [EventType.file_access, EventType.network_connect]
    )
    step(StepKind.tool_result, f"activity {len(activity)}")
    trig = [eid for a in bundle.alerts for eid in a.trigger_event_ids]
    events = store.get_events(trig)
    net = [e for e in activity if e.event_type == EventType.network_connect]
    step(StepKind.report, "Report ready")
    return Report(
        report_id=new_id("rpt"),
        incident_id=incident_id,
        created_at=utcnow(),
        mode=ReportMode.rules_only,
        verdict=Verdict.malicious,
        confidence=0.6,
        title="Credential theft attempt via fake invoice",
        executive_summary="A fake invoice ran hidden PowerShell that read canary secrets.",
        technical_summary="tech",
        timeline=[
            ReportTimelineItem(ts=e.ts, event_id=e.event_id, description="x") for e in events
        ],
        findings=[
            Finding(
                finding_id="f1", claim="canary read", type="confirmed", evidence_event_ids=trig[:1]
            )
        ],
        recommended_actions=[
            ProposedAction(
                action_type="kill_process",
                target=ActionTarget(kind="process", pid=4412, process_guid=PS_GUID, image=PS_IMAGE),
                reason="r",
                risk="r",
                reversible=False,
                evidence_event_ids=trig[:1],
            ),
            ProposedAction(
                action_type="block_connection",
                target=ActionTarget(kind="connection", ip=net[0].dst_ip, port=9000),
                reason="r",
                risk="r",
                reversible=True,
                evidence_event_ids=[net[0].event_id],
            ),
            ProposedAction(
                action_type="quarantine_file",
                target=ActionTarget(kind="file", path=INV_IMAGE),
                reason="r",
                risk="r",
                reversible=True,
                evidence_event_ids=trig[:1],
            ),
        ],
    )


@pytest.fixture
def make_client(tmp_path: Path) -> Iterator[Callable[..., TestClient]]:
    clients: list[TestClient] = []

    def factory(investigate_fn=fake_investigate, **overrides) -> TestClient:
        values = dict(
            sentinel_env="dev",
            sentinel_db_path=str(tmp_path / f"t{len(clients)}.db"),
            sentinel_agent_token=TOKEN,
            sentinel_auto_investigate=False,
            sentinel_server_ip="10.9.9.9",
            llm_provider="none",
            investigate_delay_s=0,
        )
        values.update(overrides)
        settings = Settings(_env_file=None, **values)
        client = TestClient(create_app(settings, investigate_fn))
        client.__enter__()
        clients.append(client)
        return client

    yield factory
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def client(make_client) -> TestClient:
    return make_client()


def load_fixture(client: TestClient) -> str:
    r = client.post("/api/v1/dev/load-fixture?name=scenario_invoice")
    assert r.status_code == 200, r.text
    ids = r.json()["incident_ids"]
    assert len(ids) == 1
    return ids[0]


def wait_for(fn: Callable[[], bool], timeout: float = 5.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if fn():
            return
        time.sleep(0.05)
    raise AssertionError("condition not met in time")


def wait_report(client: TestClient, iid: str) -> dict:
    wait_for(lambda: client.get(f"/api/v1/incidents/{iid}/report").status_code == 200)
    return client.get(f"/api/v1/incidents/{iid}/report").json()


def action_by_type(client: TestClient, iid: str, action_type: str) -> dict:
    acts = client.get(f"/api/v1/incidents/{iid}").json()["actions"]
    return next(a for a in acts if a["action_type"] == action_type and a["status"] != "rejected")

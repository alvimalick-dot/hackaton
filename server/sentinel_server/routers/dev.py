"""Dev-only fixture loader: replays a fixture through the real ingest path."""

import re
import time
import uuid

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sentinel_shared.api import AlertBatchRequest, LoadFixtureResponse, RegisterRequest
from sentinel_shared.enums import IncidentStatus
from sentinel_shared.ids import new_id
from sentinel_shared.models import Fixture
from sentinel_shared.timeutil import utcnow
from sqlalchemy import select

from ..config import REPO_ROOT
from ..context import AppContext
from ..deps import get_ctx
from ..errors import ApiError, not_found
from ..models_db import IncidentRow
from ..services import hosts, incidents, ingest
from ..services.runner import configured_provider
from .events import ingest_alerts

router = APIRouter(prefix="/dev", tags=["dev"])

FIXTURE_DIR = REPO_ROOT / "fixtures"
_NAME = re.compile(r"^[a-z0-9_]{1,64}$")


@router.post("/load-fixture", response_model=LoadFixtureResponse)
def load_fixture(
    name: str = Query(default="scenario_invoice"),
    fresh: bool = Query(default=False),
    ctx: AppContext = Depends(get_ctx),
) -> LoadFixtureResponse:
    if not ctx.settings.is_dev:
        raise not_found("Endpoint")
    if not _NAME.match(name):
        raise ApiError(422, "validation_error", "Invalid fixture name")
    path = FIXTURE_DIR / f"{name}.json"
    if not path.is_file():
        raise not_found("Fixture")
    fx = Fixture.model_validate_json(path.read_text(encoding="utf-8"))
    if fresh:
        fx = _refresh(fx)

    with ctx.unit() as unit:
        row = hosts.register(
            unit.session,
            RegisterRequest(
                hostname=fx.host.hostname,
                label=fx.host.label,
                os_version=fx.host.os_version,
                ip=fx.host.ip,
                agent_version=fx.host.agent_version,
            ),
            utcnow(),
        )
        host_id = row.host_id
        if fresh:
            _close_open(unit, host_id)
        unit.publish("host.updated", hosts.to_model(unit.session, row, ctx.settings, utcnow()))
        events = [e.model_copy(update={"host_id": host_id}) for e in fx.events]
        ingest.insert_events(unit, host_id, events)

    alerts = [a.model_copy(update={"host_id": host_id, "incident_id": None}) for a in fx.alerts]
    result = ingest_alerts(ctx, host_id, AlertBatchRequest(host_id=host_id, alerts=alerts))
    return LoadFixtureResponse(incident_ids=result.incident_ids)


def _refresh(fx: Fixture) -> Fixture:
    """Demo replay: new IDs/record_ids and timestamps shifted so the attack ends now."""
    shift = utcnow() - max(e.ts for e in fx.events)
    offset = (int(time.time()) % 1_000_000) * 1000
    id_map = {e.event_id: new_id("evt") for e in fx.events}
    guids = {g for e in fx.events for g in (e.process_guid, e.parent_process_guid) if g}
    guid_map = {g: "{" + str(uuid.uuid4()) + "}" for g in guids}
    events = [
        e.model_copy(
            update={
                "event_id": id_map[e.event_id],
                "record_id": e.record_id + offset,
                "ts": e.ts + shift,
                "process_guid": guid_map.get(e.process_guid, e.process_guid),
                "parent_process_guid": guid_map.get(e.parent_process_guid, e.parent_process_guid),
            }
        )
        for e in fx.events
    ]
    alerts = [
        a.model_copy(
            update={
                "alert_id": new_id("alr"),
                "ts": a.ts + shift,
                "trigger_event_ids": [id_map.get(x, x) for x in a.trigger_event_ids],
                "process_guid": guid_map.get(a.process_guid, a.process_guid),
            }
        )
        for a in fx.alerts
    ]
    return fx.model_copy(update={"events": events, "alerts": alerts})


def _close_open(unit, host_id: str) -> None:  # type: ignore[no-untyped-def]
    """Demo reset: resolve this host's open incidents so the replay starts a new one."""
    now = utcnow()
    rows = unit.session.scalars(
        select(IncidentRow).where(
            IncidentRow.host_id == host_id, IncidentRow.status.in_(incidents._OPEN)
        )
    ).all()
    for inc in rows:
        incidents.set_status(unit.session, inc, IncidentStatus.resolved, now)
        unit.publish("incident.updated", incidents.to_model(unit.session, inc))


class AiModeRequest(BaseModel):
    enabled: bool


class AiModeResponse(BaseModel):
    enabled: bool
    configured: bool
    provider: str
    model: str


def _ai_mode(ctx: AppContext) -> AiModeResponse:
    provider = configured_provider(ctx)
    return AiModeResponse(
        enabled=ctx.ai_enabled and provider != "none",
        configured=provider != "none",
        provider=provider,
        model=ctx.settings.llm_model,
    )


@router.get("/ai-mode", response_model=AiModeResponse)
def get_ai_mode(ctx: AppContext = Depends(get_ctx)) -> AiModeResponse:
    """Dev/demo only: is the AI investigator switched on?"""
    if not ctx.settings.is_dev:
        raise not_found("Endpoint")
    return _ai_mode(ctx)


@router.post("/ai-mode", response_model=AiModeResponse)
def set_ai_mode(body: AiModeRequest, ctx: AppContext = Depends(get_ctx)) -> AiModeResponse:
    """Dev/demo only: switch between AI investigation and rules-only at runtime."""
    if not ctx.settings.is_dev:
        raise not_found("Endpoint")
    ctx.ai_enabled = body.enabled
    return _ai_mode(ctx)

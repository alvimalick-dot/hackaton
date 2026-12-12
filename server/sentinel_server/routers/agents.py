"""Agent-facing endpoints: register, heartbeat, commands long-poll, results, allowlist."""

import asyncio

from fastapi import APIRouter, Depends, Query
from fastapi.concurrency import run_in_threadpool
from sentinel_shared.api import (
    AllowlistResponse,
    CommandsResponse,
    HeartbeatRequest,
    HeartbeatResponse,
    OkResponse,
    RegisterRequest,
    RegisterResponse,
)
from sentinel_shared.models import Command, CommandResult
from sentinel_shared.timeutil import utcnow
from sqlalchemy import select

from .. import convert
from ..context import AppContext
from ..deps import get_ctx, require_agent
from ..models_db import FeedbackRow, IncidentRow
from ..services import actions, hosts

router = APIRouter(tags=["agent"], dependencies=[Depends(require_agent)])

POLL_STEP_S = 0.5
MAX_WAIT_S = 10


@router.post("/agents/register", response_model=RegisterResponse)
def register(body: RegisterRequest, ctx: AppContext = Depends(get_ctx)) -> RegisterResponse:
    now = utcnow()
    with ctx.unit() as unit:
        row = hosts.register(unit.session, body, now)
        host = hosts.to_model(unit.session, row, ctx.settings, now)
        unit.publish("host.updated", host)
    return RegisterResponse(host_id=row.host_id)


@router.post("/agents/heartbeat", response_model=HeartbeatResponse)
def heartbeat(body: HeartbeatRequest, ctx: AppContext = Depends(get_ctx)) -> HeartbeatResponse:
    now = utcnow()
    with ctx.unit() as unit:
        hosts.heartbeat(unit.session, body, now)
    return HeartbeatResponse(server_time=now)


@router.get("/agents/{host_id}/commands", response_model=CommandsResponse)
async def poll_commands(
    host_id: str,
    wait: float = Query(default=MAX_WAIT_S, ge=0, le=MAX_WAIT_S),
    ctx: AppContext = Depends(get_ctx),
) -> CommandsResponse:
    def take() -> list[Command]:
        now = utcnow()
        with ctx.unit() as unit:
            hosts.touch(unit.session, host_id, now)
            return actions.take_commands(unit, host_id, now)

    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait
    while True:
        commands = await run_in_threadpool(take)
        if commands or loop.time() >= deadline:
            return CommandsResponse(commands=commands)
        await asyncio.sleep(min(POLL_STEP_S, max(0.0, deadline - loop.time())))


@router.post("/commands/{command_id}/result", response_model=OkResponse)
def command_result(
    command_id: str, body: CommandResult, ctx: AppContext = Depends(get_ctx)
) -> OkResponse:
    result = body.model_copy(update={"command_id": command_id})
    with ctx.unit() as unit:
        actions.record_result(unit, result, None, utcnow())
    return OkResponse()


@router.get("/agents/{host_id}/allowlist", response_model=AllowlistResponse)
def allowlist(host_id: str, ctx: AppContext = Depends(get_ctx)) -> AllowlistResponse:
    with ctx.unit() as unit:
        hosts.touch(unit.session, host_id, utcnow())
        rows = unit.session.scalars(
            select(FeedbackRow)
            .join(IncidentRow, IncidentRow.incident_id == FeedbackRow.incident_id)
            .where(
                IncidentRow.host_id == host_id,
                FeedbackRow.kind == "false_positive",
                FeedbackRow.allow_kind.is_not(None),
                FeedbackRow.allow_value.is_not(None),
            )
            .order_by(FeedbackRow.created_at)
        ).all()
        return AllowlistResponse(items=[convert.feedback(r) for r in rows])

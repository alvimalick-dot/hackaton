"""Admin decisions on proposed response actions."""

from fastapi import APIRouter, Depends
from sentinel_shared.api import ApproveRequest, RejectRequest, UndoRequest
from sentinel_shared.models import Action
from sentinel_shared.timeutil import utcnow

from ..context import AppContext
from ..deps import get_ctx
from ..services import actions

router = APIRouter(prefix="/actions", tags=["dashboard"])


@router.post("/{action_id}/approve", response_model=Action)
def approve(action_id: str, body: ApproveRequest, ctx: AppContext = Depends(get_ctx)) -> Action:
    with ctx.unit() as unit:
        return actions.approve(unit, ctx.settings, action_id, body.decided_by, utcnow())


@router.post("/{action_id}/reject", response_model=Action)
def reject(action_id: str, body: RejectRequest, ctx: AppContext = Depends(get_ctx)) -> Action:
    with ctx.unit() as unit:
        return actions.reject(unit, action_id, body.decided_by, body.note, utcnow())


@router.post("/{action_id}/undo", response_model=Action)
def undo(action_id: str, body: UndoRequest, ctx: AppContext = Depends(get_ctx)) -> Action:
    with ctx.unit() as unit:
        return actions.undo(unit, ctx.settings, action_id, body.decided_by, utcnow())

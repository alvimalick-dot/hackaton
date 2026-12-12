from fastapi import APIRouter, Depends
from sentinel_shared.api import HealthResponse
from sqlalchemy import text

from .. import __version__
from ..context import AppContext
from ..deps import get_ctx
from ..services.runner import investigator_settings

router = APIRouter(tags=["dashboard"])


@router.get("/health", response_model=HealthResponse)
def health(ctx: AppContext = Depends(get_ctx)) -> HealthResponse:
    try:
        with ctx.db.session() as s:
            s.execute(text("SELECT 1"))
        db_state = "ok"
    except Exception:  # noqa: BLE001 - health must answer, not raise
        db_state = "error"
    runner = ctx.runner
    available = (
        investigator_settings(ctx).provider != "none"
        and runner is not None
        and runner.investigator_installed
    )
    return HealthResponse(
        llm_provider=ctx.settings.llm_provider,
        llm_available=available,
        db=db_state,
        version=__version__,
    )

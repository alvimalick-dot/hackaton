from fastapi import APIRouter, Depends
from sentinel_shared.api import LabRun, LabRunsResponse
from sqlalchemy import select

from ..context import AppContext
from ..deps import get_ctx
from ..errors import conflict
from ..models_db import LabRunRow

router = APIRouter(prefix="/lab", tags=["lab"])


@router.get("/runs", response_model=LabRunsResponse)
def list_runs(ctx: AppContext = Depends(get_ctx)) -> LabRunsResponse:
    with ctx.db.session() as s:
        rows = s.scalars(select(LabRunRow).order_by(LabRunRow.started_at.desc())).all()
        return LabRunsResponse(
            items=[
                LabRun(run_id=r.run_id, started_at=r.started_at, results=r.results) for r in rows
            ]
        )


@router.post("/runs", response_model=LabRun)
def store_run(body: LabRun, ctx: AppContext = Depends(get_ctx)) -> LabRun:
    with ctx.unit() as unit:
        if unit.session.get(LabRunRow, body.run_id) is not None:
            raise conflict("Lab run already stored")
        unit.session.add(
            LabRunRow(run_id=body.run_id, started_at=body.started_at, results=body.results)
        )
    return body

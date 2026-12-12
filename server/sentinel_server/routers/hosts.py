from fastapi import APIRouter, Depends
from sentinel_shared.api import HostDetail, HostsResponse
from sentinel_shared.timeutil import utcnow

from ..context import AppContext
from ..deps import get_ctx
from ..services import hosts, incidents

router = APIRouter(prefix="/hosts", tags=["dashboard"])


@router.get("", response_model=HostsResponse)
def list_hosts(ctx: AppContext = Depends(get_ctx)) -> HostsResponse:
    with ctx.db.session() as s:
        return HostsResponse(items=hosts.list_hosts(s, ctx.settings, utcnow()))


@router.get("/{host_id}", response_model=HostDetail)
def get_host(host_id: str, ctx: AppContext = Depends(get_ctx)) -> HostDetail:
    with ctx.db.session() as s:
        host = hosts.to_model(s, hosts.get_row(s, host_id), ctx.settings, utcnow())
        return HostDetail(**host.model_dump(), recent_incidents=incidents.recent(s, 10, host_id))

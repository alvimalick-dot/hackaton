from fastapi import APIRouter, Depends
from sentinel_shared.api import OverviewResponse
from sentinel_shared.enums import HostStatus, Severity
from sentinel_shared.timeutil import utcnow
from sqlalchemy import func, select

from ..context import AppContext
from ..deps import get_ctx
from ..models_db import IncidentRow, ReportRow
from ..services import actions, hosts, incidents

router = APIRouter(tags=["dashboard"])


@router.get("/overview", response_model=OverviewResponse)
def overview(ctx: AppContext = Depends(get_ctx)) -> OverviewResponse:
    with ctx.db.session() as s:
        all_hosts = hosts.list_hosts(s, ctx.settings, utcnow())
        open_rows = s.scalars(
            select(IncidentRow).where(IncidentRow.status.in_(incidents._OPEN))
        ).all()
        by_sev = {sev: 0 for sev in Severity}
        for row in open_rows:
            by_sev[Severity(row.severity)] += 1
        # Time to report = first report of each incident − incident creation.
        first_reports = (
            select(ReportRow.incident_id, func.min(ReportRow.created_at).label("first"))
            .group_by(ReportRow.incident_id)
            .subquery()
        )
        pairs = s.execute(
            select(IncidentRow.created_at, first_reports.c.first).join(
                first_reports, first_reports.c.incident_id == IncidentRow.incident_id
            )
        ).all()
        durations = []
        for created, first in pairs:
            first_dt = (
                ReportRow.created_at.type.process_result_value(first, None)
                if isinstance(first, str)
                else first
            )
            durations.append(max(0.0, (first_dt - created).total_seconds()))
        return OverviewResponse(
            hosts_total=len(all_hosts),
            hosts_online=sum(1 for h in all_hosts if h.status == HostStatus.online),
            incidents_open=len(open_rows),
            incidents_by_severity=by_sev,
            actions_pending=actions.pending_count(s),
            mean_time_to_report_s=round(sum(durations) / len(durations), 1) if durations else None,
            recent_incidents=incidents.recent(s, 5),
        )

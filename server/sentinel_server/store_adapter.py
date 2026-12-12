"""EvidenceStore (docs/08-investigator.md 8.2) implemented over the server database."""

from datetime import datetime, timedelta

from sentinel_shared.enums import EventType
from sentinel_shared.models import Feedback, NormalizedEvent
from sentinel_shared.store import Baseline, IncidentBundle, IpProfile
from sentinel_shared.timeutil import utcnow
from sqlalchemy import func, select

from . import convert
from .config import Settings
from .db import Database
from .errors import ApiError
from .models_db import EventRow, FeedbackRow, HostRow
from .services import actions, hosts, incidents

MAX_LIMIT = 200


def _limit(n: int) -> int:
    return max(1, min(n, MAX_LIMIT))


class DbEvidenceStore:
    def __init__(self, db: Database, settings: Settings) -> None:
        self._db = db
        self._settings = settings

    def get_incident(self, incident_id: str) -> IncidentBundle | None:
        with self._db.session() as s:
            try:
                inc = incidents.get_row(s, incident_id)
                host_row = hosts.get_row(s, inc.host_id)
            except ApiError:
                return None
            return IncidentBundle(
                incident=incidents.to_model(s, inc),
                alerts=incidents.alerts_as_models(s, incident_id),
                host=hosts.to_model(s, host_row, self._settings, utcnow()),
            )

    def get_event(self, event_id: str) -> NormalizedEvent | None:
        with self._db.session() as s:
            row = s.get(EventRow, event_id)
            return convert.event(row) if row else None

    def get_events(self, event_ids: list[str]) -> list[NormalizedEvent]:
        if not event_ids:
            return []
        with self._db.session() as s:
            rows = s.scalars(select(EventRow).where(EventRow.event_id.in_(set(event_ids)))).all()
            by_id = {r.event_id: convert.event(r) for r in rows}
        return [by_id[i] for i in dict.fromkeys(event_ids) if i in by_id]

    def get_process_tree(
        self, host_id: str, process_guid: str, up: int = 5, down: int = 3
    ) -> list[NormalizedEvent]:
        with self._db.session() as s:
            guids = {process_guid}
            guids.update(incidents.ancestors(s, host_id, process_guid, up))
            guids |= incidents.descendants(s, host_id, {process_guid}, depth=down)
            rows = s.scalars(
                select(EventRow)
                .where(
                    EventRow.host_id == host_id,
                    EventRow.event_type == EventType.process_start.value,
                    EventRow.process_guid.in_(guids),
                )
                .order_by(EventRow.ts)
            ).all()
            return [convert.event(r) for r in rows]

    def get_process_activity(
        self,
        host_id: str,
        process_guid: str,
        event_types: list[EventType] | None = None,
        limit: int = 50,
    ) -> list[NormalizedEvent]:
        stmt = select(EventRow).where(
            EventRow.host_id == host_id, EventRow.process_guid == process_guid
        )
        if event_types:
            stmt = stmt.where(EventRow.event_type.in_([EventType(t).value for t in event_types]))
        with self._db.session() as s:
            rows = s.scalars(stmt.order_by(EventRow.ts).limit(_limit(limit))).all()
            return [convert.event(r) for r in rows]

    def search_events(
        self,
        host_id: str,
        start: datetime,
        end: datetime,
        event_type: EventType | None = None,
        image_contains: str | None = None,
        path_contains: str | None = None,
        dst_ip: str | None = None,
        limit: int = 50,
    ) -> list[NormalizedEvent]:
        stmt = select(EventRow).where(
            EventRow.host_id == host_id, EventRow.ts >= start, EventRow.ts <= end
        )
        if event_type is not None:
            stmt = stmt.where(EventRow.event_type == EventType(event_type).value)
        if image_contains:
            stmt = stmt.where(EventRow.image.ilike(f"%{image_contains}%"))
        if path_contains:
            stmt = stmt.where(EventRow.target_path.ilike(f"%{path_contains}%"))
        if dst_ip:
            stmt = stmt.where(EventRow.dst_ip == dst_ip)
        with self._db.session() as s:
            rows = s.scalars(stmt.order_by(EventRow.ts).limit(_limit(limit))).all()
            return [convert.event(r) for r in rows]

    def get_baseline(self, host_id: str, image: str) -> Baseline:
        week_ago = utcnow() - timedelta(days=7)
        with self._db.session() as s:
            rows = s.scalars(
                select(EventRow).where(
                    EventRow.host_id == host_id,
                    EventRow.event_type == EventType.process_start.value,
                    func.lower(EventRow.image) == image.lower(),
                )
            ).all()
        parents: dict[str, int] = {}
        for r in rows:
            if r.parent_image:
                parents[r.parent_image] = parents.get(r.parent_image, 0) + 1
        return Baseline(
            first_seen=min((r.ts for r in rows), default=None),
            run_count_7d=sum(1 for r in rows if r.ts >= week_ago),
            parents=parents,
        )

    def get_ip_profile(self, host_id: str, ip: str) -> IpProfile:
        with self._db.session() as s:
            rows = s.scalars(
                select(EventRow).where(
                    EventRow.host_id == host_id,
                    EventRow.event_type == EventType.network_connect.value,
                    EventRow.dst_ip == ip,
                )
            ).all()
        return IpProfile(
            seen_count=len(rows),
            first_seen=min((r.ts for r in rows), default=None),
            processes=sorted({r.image for r in rows if r.image}),
        )

    def get_allowlist(self) -> list[Feedback]:
        with self._db.session() as s:
            rows = s.scalars(select(FeedbackRow).where(FeedbackRow.allow_kind.is_not(None))).all()
            return [convert.feedback(r) for r in rows]

    def server_ip(self) -> str:
        return actions.server_ip(self._settings)

    def host_ids(self) -> list[str]:
        with self._db.session() as s:
            return list(s.scalars(select(HostRow.host_id)).all())

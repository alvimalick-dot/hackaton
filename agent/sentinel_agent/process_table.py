"""In-memory pid -> process info table (docs/07-agent.md 7.5).

PIDs get reused by Windows, so we key on pid but verify the image on lookup.
Entries removed 60 s after a process_end event.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sentinel_shared.models import NormalizedEvent

DEFAULT_RETENTION_S = 60


@dataclass
class ProcessInfo:
    pid: int
    process_guid: str
    image: str | None
    start_ts: datetime | None = None
    expire_at: datetime | None = None


class ProcessTable:
    def __init__(self, retention_s: int = DEFAULT_RETENTION_S) -> None:
        self.retention_s = retention_s
        self._by_pid: dict[int, ProcessInfo] = {}
        self._lock = threading.Lock()

    def update_from_event(self, event: NormalizedEvent) -> None:
        if event.event_type == "process_start" and event.pid is not None:
            guid = event.process_guid or ""
            if not guid:
                return
            with self._lock:
                self._by_pid[event.pid] = ProcessInfo(
                    pid=event.pid,
                    process_guid=guid,
                    image=event.image,
                    start_ts=event.ts,
                )
        elif event.event_type == "process_end" and event.pid is not None:
            with self._lock:
                info = self._by_pid.get(event.pid)
                if info is not None:
                    info.expire_at = _now() + timedelta(seconds=self.retention_s)

    def lookup(self, pid: int | None, image: str | None = None) -> str | None:
        if pid is None:
            return None
        with self._lock:
            info = self._by_pid.get(pid)
        if info is None:
            return None
        if image and info.image and info.image.lower() != image.lower():
            return None
        return info.process_guid

    def get(self, pid: int | None) -> ProcessInfo | None:
        if pid is None:
            return None
        with self._lock:
            return self._by_pid.get(pid)

    def cleanup(self, now: datetime | None = None) -> None:
        current = now or _now()
        with self._lock:
            expired = [
                pid
                for pid, info in self._by_pid.items()
                if info.expire_at is not None and info.expire_at <= current
            ]
            for pid in expired:
                self._by_pid.pop(pid, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._by_pid)


def _now() -> datetime:
    return datetime.now(UTC)

"""Persistent agent state: host_id and per-channel record bookmarks."""

from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path

logger = logging.getLogger(__name__)

STATE_VERSION = 1


class AgentState:
    """Small JSON-backed state file written atomically after each poll."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.host_id: str | None = None
        self.last_record_id: dict[str, int] = {}
        self._lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except (OSError, ValueError) as exc:
            logger.warning("could not read state file %s: %s", self.path, exc)
            return
        self.host_id = data.get("host_id")
        last = data.get("last_record_id")
        if isinstance(last, dict):
            self.last_record_id = {
                str(k): int(v) for k, v in last.items() if isinstance(v, (int, float))
            }

    def save(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "version": STATE_VERSION,
                "host_id": self.host_id,
                "last_record_id": self.last_record_id,
            }
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            os.replace(tmp, self.path)

    def get_bookmark(self, channel: str) -> int | None:
        with self._lock:
            return self.last_record_id.get(channel)

    def set_bookmark(self, channel: str, record_id: int) -> None:
        with self._lock:
            current = self.last_record_id.get(channel)
            if current is None or record_id > current:
                self.last_record_id[channel] = int(record_id)

    def set_host_id(self, host_id: str) -> None:
        with self._lock:
            self.host_id = host_id

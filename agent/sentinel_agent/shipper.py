"""Batch shipping with retry and an on-disk spool (docs 7.7)."""

from __future__ import annotations

import json
import logging
import os
import queue
import threading
import time
from collections.abc import Callable
from pathlib import Path

from sentinel_shared.models import Alert, NormalizedEvent

from .api_client import ApiClient, ApiError

logger = logging.getLogger(__name__)

BACKOFF_SECONDS = (1, 2, 4, 10)


class Shipper:
    def __init__(
        self,
        api: ApiClient,
        host_id: str,
        spool_path: str | Path,
        batch_max: int = 500,
        ship_interval_s: float = 2.0,
    ) -> None:
        self.api = api
        self.host_id = host_id
        self.spool_path = Path(spool_path)
        self.batch_max = batch_max
        self.ship_interval_s = ship_interval_s
        self._queue: queue.Queue[NormalizedEvent] = queue.Queue()
        self._alert_source: Callable[[], list[Alert]] | None = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.counters = {
            "events_sent": 0,
            "events_duplicate": 0,
            "alerts_sent": 0,
            "spooled": 0,
            "drained": 0,
        }

    # -- setup -------------------------------------------------------------
    def set_alert_source(self, source: Callable[[], list[Alert]]) -> None:
        self._alert_source = source

    def enqueue_event(self, event: NormalizedEvent) -> None:
        self._queue.put(event)

    def enqueue_events(self, events: list[NormalizedEvent]) -> None:
        for event in events:
            self._queue.put(event)

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="shipper", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.flush_once()
            except Exception:  # noqa: BLE001 - keep the agent alive
                logger.exception("shipper flush failed")
            self._stop.wait(self.ship_interval_s)

    # -- work --------------------------------------------------------------
    def flush_once(self) -> None:
        if not self._drain_spool():
            return  # server unreachable; do not add more pressure
        batch = self._take_batch()
        if batch:
            self._send_events(batch)
        if self._alert_source is not None:
            alerts = self._alert_source()
            if alerts:
                self._send_alerts(alerts)

    def _take_batch(self) -> list[NormalizedEvent]:
        batch: list[NormalizedEvent] = []
        while len(batch) < self.batch_max:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return batch

    def _send_events(self, events: list[NormalizedEvent]) -> bool:
        for attempt, delay in enumerate(BACKOFF_SECONDS):
            try:
                response = self.api.send_events(self.host_id, events)
                with self._lock:
                    self.counters["events_sent"] += response.accepted
                    self.counters["events_duplicate"] += response.duplicates
                return True
            except ApiError as exc:
                if exc.status_code is not None:
                    logger.error("server rejected %d events: %s", len(events), exc)
                    return False
                if self._stop.is_set():
                    break
                if attempt < len(BACKOFF_SECONDS) - 1:
                    time.sleep(delay)
        self._spool("events", [event.model_dump(mode="json") for event in events])
        return False

    def _send_alerts(self, alerts: list[Alert]) -> bool:
        try:
            response = self.api.send_alerts(self.host_id, alerts)
            with self._lock:
                self.counters["alerts_sent"] += response.accepted
            return True
        except ApiError as exc:
            if exc.status_code is None:
                self._spool("alerts", [alert.model_dump(mode="json") for alert in alerts])
            else:
                logger.error("server rejected %d alerts: %s", len(alerts), exc)
            return False

    # -- spool -------------------------------------------------------------
    def _spool(self, kind: str, payload: list[dict]) -> None:
        self.spool_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps({"kind": kind, "host_id": self.host_id, "items": payload})
        with self.spool_path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
        with self._lock:
            self.counters["spooled"] += len(payload)
        logger.warning("spooled %d %s to %s", len(payload), kind, self.spool_path)

    def _drain_spool(self) -> bool:
        if not self.spool_path.is_file():
            return True
        lines = self.spool_path.read_text(encoding="utf-8").splitlines()
        if not lines:
            self.spool_path.unlink(missing_ok=True)
            return True
        remaining: list[str] = []
        for index, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            ok = self._replay(entry)
            if not ok:
                remaining = [ln for ln in lines[index:] if ln.strip()]
                break
            with self._lock:
                self.counters["drained"] += len(entry.get("items", []))
        if remaining:
            tmp = self.spool_path.with_suffix(".tmp")
            tmp.write_text("\n".join(remaining) + "\n", encoding="utf-8")
            os.replace(tmp, self.spool_path)
            return False
        self.spool_path.unlink(missing_ok=True)
        return True

    def _replay(self, entry: dict) -> bool:
        kind = entry.get("kind")
        items = entry.get("items", [])
        if kind == "events":
            events = [NormalizedEvent.model_validate(item) for item in items]
            return self._send_events(events)
        if kind == "alerts":
            alerts = [Alert.model_validate(item) for item in items]
            return self._send_alerts(alerts)
        return True

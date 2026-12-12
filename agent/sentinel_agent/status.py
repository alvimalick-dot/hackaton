"""One-line console status every few seconds (docs 7.2)."""

from __future__ import annotations

import logging
import threading

from .process_table import ProcessTable
from .shipper import Shipper
from .state import AgentState

logger = logging.getLogger("sentinel_agent.status")


class StatusReporter:
    def __init__(
        self,
        state: AgentState,
        shipper: Shipper,
        process_table: ProcessTable,
        interval_s: float = 5.0,
    ) -> None:
        self.state = state
        self.shipper = shipper
        self.process_table = process_table
        self.interval_s = interval_s
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="status", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)

    def _loop(self) -> None:
        while not self._stop.wait(self.interval_s):
            counters = self.shipper.counters
            logger.info(
                "host=%s sysmon=%s security=%s procs=%d events=%d alerts=%d spooled=%d",
                self.state.host_id or "-",
                self.state.get_bookmark("sysmon") or "-",
                self.state.get_bookmark("security") or "-",
                len(self.process_table),
                counters.get("events_sent", 0),
                counters.get("alerts_sent", 0),
                counters.get("spooled", 0),
            )

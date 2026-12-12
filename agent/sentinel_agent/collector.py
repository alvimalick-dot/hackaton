"""Read Sysmon and Security (4663) channels via the Windows Event Log API.

Uses pywin32 ``EvtQuery``/``EvtNext``/``EvtRender`` and persists a record-id
bookmark per channel (docs/07-agent.md 7.5).
"""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from dataclasses import dataclass

try:  # pywin32 is only importable on Windows
    import win32evtlog  # type: ignore
except ImportError:  # pragma: no cover - non-Windows test hosts
    win32evtlog = None  # type: ignore

logger = logging.getLogger(__name__)

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

SYSMON_LOG = "Microsoft-Windows-Sysmon/Operational"
SECURITY_LOG = "Security"
SECURITY_EVENT_ID = 4663

CHANNEL_LOGS = {"sysmon": SYSMON_LOG, "security": SECURITY_LOG}


class CollectorUnavailable(RuntimeError):
    pass


@dataclass
class RawEvent:
    channel: str
    record_id: int
    xml: str


def _require_win32() -> None:
    if win32evtlog is None:
        raise CollectorUnavailable("pywin32 is not installed; cannot read event logs")


def _xpath(channel: str, last_record_id: int) -> str:
    if channel == "security":
        return f"*[System[(EventID={SECURITY_EVENT_ID}) and EventRecordID > {last_record_id}]]"
    return f"*[System[EventRecordID > {last_record_id}]]"


def _latest_xpath(channel: str) -> str:
    if channel == "security":
        return f"*[System[EventID={SECURITY_EVENT_ID}]]"
    return "*"


def _record_id_from_xml(xml: str) -> int:
    root = ET.fromstring(xml)
    system = root.find(f"{NS}System")
    if system is None:
        raise ValueError("event xml has no System element")
    value = system.find(f"{NS}EventRecordID")
    if value is None or value.text is None:
        raise ValueError("event xml has no EventRecordID")
    return int(value.text)


class Collector:
    def __init__(self, max_per_poll: int = 500, batch: int = 100) -> None:
        _require_win32()
        self.max_per_poll = max_per_poll
        self.batch = batch

    def _query(self, channel: str, xpath: str, reverse: bool = False):
        flags = win32evtlog.EvtQueryChannelPath
        if reverse:
            flags |= win32evtlog.EvtQueryReverseDirection
        return win32evtlog.EvtQuery(CHANNEL_LOGS[channel], flags, xpath)

    def latest_record_id(self, channel: str) -> int | None:
        handle = self._query(channel, _latest_xpath(channel), reverse=True)
        try:
            events = win32evtlog.EvtNext(handle, 1)
        except Exception:  # noqa: BLE001 - pywin32 raises pywintypes.error on empty
            return None
        finally:
            _close(handle)
        if not events:
            return None
        xml = win32evtlog.EvtRender(events[0], win32evtlog.EvtRenderEventXml)
        return _record_id_from_xml(xml)

    def read_new(self, channel: str, last_record_id: int | None) -> list[RawEvent]:
        """Return events newer than ``last_record_id``.

        On first start (``None``) we return nothing and let the caller start
        from the latest record, so we never replay history.
        """
        if last_record_id is None:
            return []
        handle = self._query(channel, _xpath(channel, last_record_id))
        results: list[RawEvent] = []
        try:
            while len(results) < self.max_per_poll:
                try:
                    events = win32evtlog.EvtNext(handle, self.batch)
                except Exception:  # noqa: BLE001 - no more items
                    break
                if not events:
                    break
                for event in events:
                    xml = win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
                    try:
                        record_id = _record_id_from_xml(xml)
                    except (ValueError, ET.ParseError):
                        continue
                    results.append(RawEvent(channel, record_id, xml))
                    if len(results) >= self.max_per_poll:
                        break
        finally:
            _close(handle)
        return results


def _close(handle) -> None:
    try:
        win32evtlog.EvtClose(handle)
    except Exception:  # noqa: BLE001 - best effort
        pass


def bootstrap(collector: Collector, state) -> None:
    """Set each channel bookmark to its latest record id (start from now)."""
    for channel in CHANNEL_LOGS:
        try:
            latest = collector.latest_record_id(channel)
        except Exception as exc:  # noqa: BLE001 - e.g. Security log needs Admin
            logger.warning("could not read latest %s record id: %s", channel, exc)
            continue
        if latest is not None:
            state.set_bookmark(channel, latest)
            logger.info("bookmarked %s at record %s", channel, latest)
    state.save()

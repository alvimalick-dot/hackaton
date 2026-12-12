"""Agent entry point: ``python -m sentinel_agent`` (run as Administrator)."""

from __future__ import annotations

import logging
import signal
import sys
import threading
import time

from sentinel_shared.api import RegisterRequest

from . import __version__
from .api_client import ApiClient, ApiError
from .collector import CHANNEL_LOGS, Collector, CollectorUnavailable
from .commands import CommandRunner
from .config import Config
from .normalizer import parse
from .process_table import ProcessTable
from .rules import RuleEngine
from .shipper import Shipper
from .state import AgentState
from .status import StatusReporter

logger = logging.getLogger(__name__)


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    config = Config.from_env()
    logger.info("SENTINEL agent v%s starting (server=%s, label=%s)",
                __version__, config.server_url, config.host_label)
    if sys.platform == "win32":
        _warn_if_not_admin()

    stop = threading.Event()
    _install_signal_handlers(stop)

    state = AgentState(config.state_path)
    api = ApiClient(config.api_base, config.agent_token, config.request_timeout_s)
    shipper: Shipper | None = None
    reporter: StatusReporter | None = None
    try:
        if not config.agent_token:
            logger.warning("SENTINEL_AGENT_TOKEN is empty; the server will reject requests")
        host_id = _register(api, config, state, stop)

        try:
            collector = Collector()
        except CollectorUnavailable as exc:
            logger.error("collector unavailable: %s", exc)
            return 1

        process_table = ProcessTable()
        self_images = {_basename(sys.executable)}
        engine = RuleEngine(
            config.lab_root, server_ip=config.server_ip, self_images=self_images
        )

        shipper = Shipper(
            api,
            host_id,
            config.spool_path,
            batch_max=config.batch_max,
            ship_interval_s=config.ship_interval_s,
        )
        shipper.set_alert_source(engine.drain_alerts)
        shipper.start()

        runner = CommandRunner(api, host_id, config, process_table, stop)
        runner.start()

        heartbeat = threading.Thread(
            target=_heartbeat_loop,
            args=(api, config, host_id, engine, stop),
            name="heartbeat",
            daemon=True,
        )
        heartbeat.start()

        reporter = StatusReporter(state, shipper, process_table)
        reporter.start()

        _collect_loop(
            collector, state, host_id, process_table, engine, shipper, config, stop
        )
    except KeyboardInterrupt:
        logger.info("interrupted")
    finally:
        stop.set()
        if shipper is not None:
            try:
                shipper.flush_once()
            except Exception:  # noqa: BLE001 - best effort on shutdown
                logger.exception("final flush failed")
            shipper.stop()
        if reporter is not None:
            reporter.stop()
        state.save()
        api.close()
        logger.info("agent stopped")
    return 0


def _register(
    api: ApiClient, config: Config, state: AgentState, stop: threading.Event
) -> str:
    if state.host_id:
        logger.info("using stored host_id %s", state.host_id)
        return state.host_id
    attempt = 0
    while not stop.is_set():
        try:
            request = RegisterRequest(
                hostname=config.hostname,
                label=config.host_label,
                os_version=config.os_version,
                ip=config.ip,
                agent_version=config.agent_version,
            )
            response = api.register(request)
            state.set_host_id(response.host_id)
            state.save()
            logger.info("registered as %s", response.host_id)
            return response.host_id
        except ApiError as exc:
            attempt += 1
            delay = min(2**attempt, 10)
            logger.warning("registration failed (%s); retrying in %ss", exc, delay)
            stop.wait(delay)
    raise SystemExit(0)


def _collect_loop(
    collector: Collector,
    state: AgentState,
    host_id: str,
    process_table: ProcessTable,
    engine: RuleEngine,
    shipper: Shipper,
    config: Config,
    stop: threading.Event,
) -> None:
    last_cleanup = time.monotonic()
    while not stop.is_set():
        for channel in CHANNEL_LOGS:
            bookmark = state.get_bookmark(channel)
            if bookmark is None:
                try:
                    latest = collector.latest_record_id(channel)
                except Exception as exc:  # noqa: BLE001 - Security log needs Admin
                    logger.warning("cannot read latest %s record: %s", channel, exc)
                    continue
                if latest is not None:
                    state.set_bookmark(channel, latest)
                continue
            try:
                raws = collector.read_new(channel, bookmark)
            except Exception as exc:  # noqa: BLE001
                logger.warning("collector %s failed: %s", channel, exc)
                continue
            for raw in raws:
                event = parse(
                    raw.xml,
                    host_id,
                    channel=channel,
                    process_table=process_table,
                    self_images=engine.self_images,
                )
                if event is None:
                    state.set_bookmark(channel, raw.record_id)
                    continue
                process_table.update_from_event(event)
                engine.evaluate(event)
                shipper.enqueue_event(event)
                state.set_bookmark(channel, raw.record_id)
            if raws:
                state.save()

        now = time.monotonic()
        if now - last_cleanup > 30:
            process_table.cleanup()
            last_cleanup = now
        stop.wait(config.poll_interval_s)


def _heartbeat_loop(
    api: ApiClient,
    config: Config,
    host_id: str,
    engine: RuleEngine,
    stop: threading.Event,
) -> None:
    last_allowlist = 0.0
    while not stop.is_set():
        try:
            api.heartbeat(host_id, config.ip)
        except ApiError as exc:
            logger.warning("heartbeat failed: %s", exc)
        now = time.monotonic()
        if now - last_allowlist >= config.allowlist_refresh_s:
            try:
                engine.update_allowlist(api.get_allowlist(host_id))
                last_allowlist = now
            except ApiError as exc:
                logger.warning("allowlist refresh failed: %s", exc)
        stop.wait(config.heartbeat_s)


def _install_signal_handlers(stop: threading.Event) -> None:
    def _handler(signum, frame):  # noqa: ANN001, ARG001
        logger.info("signal %s received; shutting down", signum)
        stop.set()

    signal.signal(signal.SIGINT, _handler)
    try:
        signal.signal(signal.SIGTERM, _handler)
    except (AttributeError, ValueError):  # pragma: no cover - platform dependent
        pass


def _warn_if_not_admin() -> None:
    try:
        import ctypes

        if not ctypes.windll.shell32.IsUserAnAdmin():  # type: ignore[attr-defined]
            logger.warning("agent is not running as Administrator; Security log may be unreadable")
    except Exception:  # noqa: BLE001 - advisory only
        pass


def _basename(path: str) -> str:
    import ntpath

    return ntpath.basename(path).lower()


if __name__ == "__main__":
    raise SystemExit(main())

"""FastAPI app: CORS, routers, startup (DB init, background loops), /ws."""

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from dotenv import load_dotenv
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from sentinel_shared.store import InvestigateFn
from sentinel_shared.timeutil import utcnow

from . import __version__
from .config import REPO_ROOT, Settings, get_settings
from .context import AppContext
from .db import Database
from .errors import install_handlers
from .routers import actions, agents, dev, events, health, hosts, incidents, lab, overview
from .services import actions as action_service
from .services.hosts import HostStatusMonitor
from .services.runner import InvestigationRunner
from .ws import Hub

log = logging.getLogger("sentinel_server")

API_PREFIX = "/api/v1"


async def _expiry_loop(ctx: AppContext) -> None:
    def tick() -> None:
        with ctx.unit() as unit:
            action_service.expire_commands(unit, utcnow())

    while True:
        await asyncio.sleep(ctx.settings.expiry_interval_s)
        try:
            await run_in_threadpool(tick)
        except Exception:
            log.exception("command expiry loop failed")


async def _host_status_loop(ctx: AppContext, monitor: HostStatusMonitor) -> None:
    def tick() -> None:
        with ctx.unit() as unit:
            for host in monitor.changed(unit.session, ctx.settings, utcnow()):
                unit.publish("host.updated", host)

    while True:
        try:
            await run_in_threadpool(tick)
        except Exception:
            log.exception("host status loop failed")
        await asyncio.sleep(ctx.settings.host_status_interval_s)


def create_app(
    settings: Settings | None = None, investigate_fn: InvestigateFn | None = None
) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        # The Anthropic SDK reads ANTHROPIC_API_KEY from the process environment.
        load_dotenv(REPO_ROOT / ".env", override=False)
        db = Database(settings.db_path)
        db.init()
        hub = Hub()
        hub.bind(asyncio.get_running_loop())
        ctx = AppContext(settings, db, hub)
        ctx.runner = InvestigationRunner(ctx, investigate_fn)
        app.state.ctx = ctx
        if not settings.sentinel_agent_token.get_secret_value():
            log.warning("SENTINEL_AGENT_TOKEN is empty: all agent requests will be rejected")
        tasks = [
            asyncio.create_task(_expiry_loop(ctx)),
            asyncio.create_task(_host_status_loop(ctx, HostStatusMonitor())),
        ]
        log.info("SENTINEL server %s started (env=%s)", __version__, settings.sentinel_env)
        try:
            yield
        finally:
            for t in tasks:
                t.cancel()
            for t in tasks:
                with contextlib.suppress(asyncio.CancelledError):
                    await t
            ctx.runner.shutdown()
            db.dispose()

    app = FastAPI(title="SENTINEL AI", version=__version__, lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "X-Sentinel-Agent-Token"],
    )
    install_handlers(app)
    for module in (health, agents, events, incidents, actions, hosts, overview, lab, dev):
        app.include_router(module.router, prefix=API_PREFIX)

    @app.websocket("/ws")
    async def websocket(ws: WebSocket) -> None:
        ctx: AppContext = ws.app.state.ctx
        client = await ctx.hub.connect(ws)

        async def ping() -> None:
            while True:
                await asyncio.sleep(ctx.settings.ws_ping_interval_s)
                await client.send("ping")

        pinger = asyncio.create_task(ping())
        try:
            await client.send(ctx.hub.message("hello", {"server_version": __version__}))
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            pass
        except Exception:  # noqa: BLE001 - a broken client must not crash the server
            log.info("websocket closed after error")
        finally:
            pinger.cancel()
            ctx.hub.disconnect(client)

    return app


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
app = create_app()

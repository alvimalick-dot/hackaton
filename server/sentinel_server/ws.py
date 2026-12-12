"""WebSocket hub (6.5): connect, broadcast, ping."""

import asyncio
import json
import logging
from typing import Any

from fastapi import WebSocket
from pydantic import BaseModel
from sentinel_shared.timeutil import format_ts, utcnow

log = logging.getLogger(__name__)


class _Client:
    def __init__(self, ws: WebSocket) -> None:
        self.ws = ws
        self.lock = asyncio.Lock()

    async def send(self, text: str) -> None:
        async with self.lock:
            await self.ws.send_text(text)


class Hub:
    def __init__(self) -> None:
        self._clients: dict[int, _Client] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    @property
    def client_count(self) -> int:
        return len(self._clients)

    async def connect(self, ws: WebSocket) -> _Client:
        await ws.accept()
        client = _Client(ws)
        self._clients[id(client)] = client
        return client

    def disconnect(self, client: _Client) -> None:
        self._clients.pop(id(client), None)

    @staticmethod
    def message(type_: str, data: BaseModel | dict[str, Any]) -> str:
        payload = data.model_dump(mode="json") if isinstance(data, BaseModel) else data
        return json.dumps({"type": type_, "ts": format_ts(utcnow()), "data": payload})

    async def broadcast(self, type_: str, data: BaseModel | dict[str, Any]) -> None:
        text = self.message(type_, data)
        for key, client in list(self._clients.items()):
            try:
                await client.send(text)
            except Exception:  # noqa: BLE001 - a dead socket must not stop the broadcast
                log.info("dropping websocket client after send failure")
                self._clients.pop(key, None)

    def publish(self, type_: str, data: BaseModel | dict[str, Any]) -> None:
        """Thread-safe fire-and-forget broadcast from any thread."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            loop.create_task(self.broadcast(type_, data))
        else:
            asyncio.run_coroutine_threadsafe(self.broadcast(type_, data), loop)

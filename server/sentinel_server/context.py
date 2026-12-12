"""Application context and unit of work (DB transaction + post-commit side effects)."""

import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel
from sqlalchemy.orm import Session

from .config import Settings
from .db import Database
from .ws import Hub

if TYPE_CHECKING:
    from .services.runner import InvestigationRunner

log = logging.getLogger(__name__)


class Unit:
    """A DB session plus WebSocket messages and callbacks to run after commit."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.messages: list[tuple[str, BaseModel | dict[str, Any]]] = []
        self.callbacks: list[Callable[[], None]] = []

    def publish(self, type_: str, data: BaseModel | dict[str, Any]) -> None:
        self.messages.append((type_, data))

    def after_commit(self, fn: Callable[[], None]) -> None:
        self.callbacks.append(fn)


class AppContext:
    def __init__(self, settings: Settings, db: Database, hub: Hub) -> None:
        self.settings = settings
        self.db = db
        self.hub = hub
        self.runner: InvestigationRunner | None = None
        # Dev/demo switch: False forces rules-only investigations at runtime.
        self.ai_enabled = True

    @contextmanager
    def unit(self) -> Iterator[Unit]:
        with self.db.session() as session:
            unit = Unit(session)
            yield unit
        for type_, data in unit.messages:
            self.hub.publish(type_, data)
        for fn in unit.callbacks:
            try:
                fn()
            except Exception:
                log.exception("post-commit callback failed")

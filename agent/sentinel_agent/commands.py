"""Command long-poll loop + safe dispatch (docs 7.8)."""

from __future__ import annotations

import logging
import os
import threading
from datetime import UTC, datetime

from sentinel_shared.models import Command, CommandResult

from . import actions, safety
from .api_client import ApiClient, ApiError
from .config import Config
from .process_table import ProcessTable

logger = logging.getLogger(__name__)


class CommandRunner:
    def __init__(
        self,
        api: ApiClient,
        host_id: str,
        config: Config,
        process_table: ProcessTable,
        stop_event: threading.Event,
    ) -> None:
        self.api = api
        self.host_id = host_id
        self.config = config
        self.process_table = process_table
        self.stop_event = stop_event
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="commands", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                commands = self.api.poll_commands(self.host_id, wait=self.config.command_wait_s)
            except ApiError as exc:
                if not self.stop_event.is_set():
                    logger.warning("command poll failed: %s", exc)
                    self.stop_event.wait(2.0)
                continue
            for command in commands:
                self.handle(command)

    def handle(self, command: Command) -> None:
        logger.info(
            "received command %s (%s %s)",
            command.command_id,
            command.kind,
            command.action_type,
        )
        check = safety.check_command(
            command,
            server_ip=self.config.server_ip,
            self_pid=os.getpid(),
            process_table=self.process_table,
        )
        if not check.allowed:
            logger.warning("command %s refused: %s", command.command_id, check.reason)
            self._post(
                CommandResult(
                    command_id=command.command_id,
                    success=False,
                    message=f"refused: {check.reason}",
                    undo_data=None,
                    executed_at=datetime.now(UTC),
                )
            )
            return

        result = actions.run(command, self.config)
        logger.info(
            "command %s -> success=%s: %s",
            command.command_id,
            result.success,
            result.message,
        )
        self._post(result)

    def _post(self, result: CommandResult) -> None:
        try:
            self.api.post_result(result)
        except ApiError as exc:
            logger.error("could not post result for %s: %s", result.command_id, exc)

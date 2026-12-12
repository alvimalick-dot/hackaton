"""HTTP client for the SENTINEL server (agent-facing endpoints, §6.4)."""

from __future__ import annotations

import logging

import httpx
from sentinel_shared.api import (
    AlertBatchRequest,
    AlertBatchResponse,
    AllowlistResponse,
    CommandsResponse,
    EventBatchRequest,
    EventBatchResponse,
    HeartbeatRequest,
    HeartbeatResponse,
    OkResponse,
    RegisterRequest,
    RegisterResponse,
)
from sentinel_shared.models import Alert, Command, CommandResult, Feedback, NormalizedEvent

logger = logging.getLogger(__name__)


class ApiError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ApiClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        timeout_s: float = 15.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        headers = {"X-Sentinel-Agent-Token": token} if token else {}
        self._client = client or httpx.Client(
            base_url=self.base_url, headers=headers, timeout=timeout_s
        )

    def close(self) -> None:
        self._client.close()

    # -- helpers -----------------------------------------------------------
    def _request(self, method: str, path: str, **kwargs) -> dict:
        try:
            response = self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise ApiError(f"network error: {exc}") from exc
        if response.status_code >= 400:
            message = response.text
            try:
                body = response.json()
                message = body.get("error", {}).get("message", message)
            except ValueError:
                pass
            raise ApiError(message, status_code=response.status_code)
        if not response.content:
            return {}
        try:
            return response.json()
        except ValueError as exc:
            raise ApiError("server returned non-JSON response") from exc

    # -- endpoints ---------------------------------------------------------
    def register(self, request: RegisterRequest) -> RegisterResponse:
        data = self._request(
            "POST", "/agents/register", json=request.model_dump(mode="json")
        )
        return RegisterResponse.model_validate(data)

    def heartbeat(self, host_id: str, ip: str) -> HeartbeatResponse:
        request = HeartbeatRequest(host_id=host_id, ip=ip)
        data = self._request(
            "POST", "/agents/heartbeat", json=request.model_dump(mode="json")
        )
        return HeartbeatResponse.model_validate(data)

    def send_events(
        self, host_id: str, events: list[NormalizedEvent]
    ) -> EventBatchResponse:
        request = EventBatchRequest(host_id=host_id, events=events)
        data = self._request(
            "POST", "/events/batch", json=request.model_dump(mode="json")
        )
        return EventBatchResponse.model_validate(data)

    def send_alerts(self, host_id: str, alerts: list[Alert]) -> AlertBatchResponse:
        request = AlertBatchRequest(host_id=host_id, alerts=alerts)
        data = self._request("POST", "/alerts", json=request.model_dump(mode="json"))
        return AlertBatchResponse.model_validate(data)

    def poll_commands(self, host_id: str, wait: int = 10) -> list[Command]:
        data = self._request(
            "GET", f"/agents/{host_id}/commands", params={"wait": wait}
        )
        return CommandsResponse.model_validate(data).commands

    def post_result(self, result: CommandResult) -> None:
        self._request(
            "POST",
            f"/commands/{result.command_id}/result",
            json=result.model_dump(mode="json"),
        )

    def get_allowlist(self, host_id: str) -> list[Feedback]:
        data = self._request("GET", f"/agents/{host_id}/allowlist")
        return AllowlistResponse.model_validate(data).items

    def health(self) -> dict:
        return self._request("GET", "/health")


def parse_ok(data: dict) -> OkResponse:
    return OkResponse.model_validate(data)

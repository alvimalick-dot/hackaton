"""FastAPI dependencies: app context and agent token check."""

import hmac

from fastapi import Header, Request

from .context import AppContext
from .errors import ApiError


def get_ctx(request: Request) -> AppContext:
    return request.app.state.ctx  # type: ignore[no-any-return]


def require_agent(
    request: Request, x_sentinel_agent_token: str | None = Header(default=None)
) -> None:
    """Agent endpoints need `X-Sentinel-Agent-Token`; fails closed when no token is configured."""
    expected = get_ctx(request).settings.sentinel_agent_token.get_secret_value()
    supplied = x_sentinel_agent_token or ""
    if not expected or not hmac.compare_digest(supplied.encode(), expected.encode()):
        raise ApiError(401, "unauthorized", "Missing or invalid agent token")

"""Anthropic / Bedrock client construction, message calls and refusal fallback (8.4, 8.10)."""

from __future__ import annotations

import logging
import os
from typing import Any

log = logging.getLogger(__name__)

MAX_TOKENS = 8192
FALLBACK_BETA = "server-side-fallback-2026-06-01"
FALLBACK_MODEL = "claude-sonnet-5-5"


class RefusalError(RuntimeError):
    """The model declined to analyse the incident (stop_reason == "refusal")."""


def create_client(provider: str) -> Any:
    if provider == "anthropic":
        import anthropic

        return anthropic.Anthropic()
    if provider == "bedrock":
        from anthropic.lib.bedrock import AnthropicBedrockMantle

        return AnthropicBedrockMantle(aws_region=os.getenv("AWS_REGION"))
    if provider == "paranine":
        from sentinel_investigator.openai_compat import paranine_client

        return paranine_client()
    if provider == "none":
        return None
    raise ValueError(f"Unsupported LLM provider: {provider}")


def model_id(provider: str, model: str) -> str:
    """Bedrock model IDs carry an `anthropic.` prefix."""
    if provider == "bedrock" and not model.startswith("anthropic."):
        return f"anthropic.{model}"
    return model


def create_message(client: Any, *, model: str, system: str, tools: list[dict[str, Any]],
                   messages: list[dict[str, Any]], effort: str, timeout_s: float,
                   allow_fallback: bool = True) -> Any:
    """One Messages API call. Tools + system stay identical across calls for prompt caching.

    On a refusal, retry once with the server-side fallback chain; the caller still checks
    `stop_reason` on the returned response.
    """
    kwargs: dict[str, Any] = {
        "model": model,
        "max_tokens": MAX_TOKENS,
        "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
        "tools": tools,
        "tool_choice": {"type": "auto"},
        "thinking": {"type": "adaptive"},
        "output_config": {"effort": effort},
        "messages": messages,
        "timeout": timeout_s,
    }
    response = client.messages.create(**kwargs)
    if getattr(response, "stop_reason", None) != "refusal" or not allow_fallback:
        return response
    log.warning("model refused; retrying once with server-side fallback")
    try:
        return client.beta.messages.create(
            **kwargs, fallbacks=[{"model": FALLBACK_MODEL}], betas=[FALLBACK_BETA])
    except Exception as exc:  # noqa: BLE001 - fallback is best effort; caller sees the refusal
        log.warning("fallback retry failed: %s", type(exc).__name__)
        return response

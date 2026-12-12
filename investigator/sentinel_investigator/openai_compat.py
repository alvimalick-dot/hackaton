"""Adapter: OpenAI-compatible endpoints (e.g. Paranine) behind the Anthropic Messages shape.

The tool loop and verifier speak the Anthropic Messages format (content blocks, tool_use /
tool_result, stop_reason). This client translates both ways so the rest of the investigator
stays unchanged. Only the subset the investigator uses is supported.
"""

from __future__ import annotations

import json
import logging
import os
import re
from types import SimpleNamespace
from typing import Any

log = logging.getLogger(__name__)

DEFAULT_BASE_URL = "https://sovereign.paranine.com/v1"


def _get(block: Any, name: str, default: Any = None) -> Any:
    if isinstance(block, dict):
        return block.get(name, default)
    return getattr(block, name, default)


def _system_text(system: Any) -> str:
    if isinstance(system, str):
        return system
    return "\n\n".join(_get(b, "text", "") for b in system or [])


def _tool_result_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    return "\n".join(_get(b, "text", "") for b in content or [])


def convert_messages(system: Any, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [{"role": "system", "content": _system_text(system)}]
    for msg in messages:
        role, content = msg["role"], msg["content"]
        if role == "system":
            # Mid-conversation system notes become user notes (broadest compatibility).
            out.append({"role": "user", "content": f"[System note] {content}"})
            continue
        if isinstance(content, str):
            out.append({"role": role, "content": content})
            continue
        if role == "assistant":
            texts = [_get(b, "text", "") for b in content if _get(b, "type") == "text"]
            calls = [
                {
                    "id": _get(b, "id"),
                    "type": "function",
                    "function": {"name": _get(b, "name"), "arguments": json.dumps(_get(b, "input") or {})},
                }
                for b in content
                if _get(b, "type") == "tool_use"
            ]
            entry: dict[str, Any] = {"role": "assistant", "content": " ".join(t for t in texts if t) or None}
            if calls:
                entry["tool_calls"] = calls
            out.append(entry)
            continue
        # user turn with tool_result blocks (and possibly text)
        for b in content:
            if _get(b, "type") == "tool_result":
                text = _tool_result_text(_get(b, "content"))
                if _get(b, "is_error"):
                    text = f"ERROR: {text}"
                out.append({"role": "tool", "tool_call_id": _get(b, "tool_use_id"), "content": text})
            elif _get(b, "type") == "text":
                out.append({"role": "user", "content": _get(b, "text", "")})
    return out


def convert_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t.get("description", ""),
                "parameters": t.get("input_schema", {"type": "object", "properties": {}}),
            },
        }
        for t in tools
    ]


def _usage(resp: Any) -> SimpleNamespace:
    u = getattr(resp, "usage", None)
    return SimpleNamespace(
        input_tokens=getattr(u, "prompt_tokens", 0) or 0,
        output_tokens=getattr(u, "completion_tokens", 0) or 0,
    )


def _parse_args(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else {}
    except json.JSONDecodeError:
        log.info("model returned invalid tool arguments")
        return {}


def _extract_json(text: str) -> Any:
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1)
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object in model output")
    return json.loads(text[start : end + 1])


class _Messages:
    def __init__(self, client: Any, max_tokens_cap: int) -> None:
        self._client = client
        self._cap = max_tokens_cap

    def create(self, *, model: str, system: Any, messages: list[dict[str, Any]],
               tools: list[dict[str, Any]] | None = None, max_tokens: int = 4096,
               timeout: float | None = None, **_ignored: Any) -> SimpleNamespace:
        kwargs: dict[str, Any] = {
            "model": model,
            "messages": convert_messages(system, messages),
            "max_tokens": min(max_tokens, self._cap),
            "timeout": timeout,
        }
        if tools:
            kwargs["tools"] = convert_tools(tools)
            kwargs["tool_choice"] = "auto"
        resp = self._client.chat.completions.create(**kwargs)
        choice = resp.choices[0]
        msg = choice.message
        blocks: list[SimpleNamespace] = []
        if msg.content:
            blocks.append(SimpleNamespace(type="text", text=msg.content))
        for i, tc in enumerate(msg.tool_calls or []):
            blocks.append(SimpleNamespace(
                type="tool_use", id=tc.id or f"call_{i}", name=tc.function.name,
                input=_parse_args(tc.function.arguments)))
        stop = "tool_use" if msg.tool_calls else ("max_tokens" if choice.finish_reason == "length" else "end_turn")
        return SimpleNamespace(content=blocks, stop_reason=stop, usage=_usage(resp))

    def parse(self, *, model: str, system: Any, messages: list[dict[str, Any]],
              output_format: Any, max_tokens: int = 2000, timeout: float | None = None,
              **_ignored: Any) -> SimpleNamespace:
        schema = json.dumps(output_format.model_json_schema())
        sys_text = (f"{_system_text(system)}\n\nRespond with ONLY one JSON object (no prose, no "
                    f"markdown) that matches this JSON schema:\n{schema}")
        last_exc: Exception | None = None
        for _ in range(2):  # one retry: open models sometimes return prose or nothing
            resp = self.create(model=model, system=sys_text, messages=messages,
                               max_tokens=max(max_tokens, 4096), timeout=timeout)
            text = " ".join(b.text for b in resp.content if b.type == "text")
            try:
                parsed = output_format.model_validate(_extract_json(text))
            except ValueError as exc:  # includes JSONDecodeError and pydantic ValidationError
                last_exc = exc
                continue
            return SimpleNamespace(parsed_output=parsed, stop_reason="end_turn", usage=resp.usage)
        raise ValueError("model did not return valid JSON") from last_exc


class OpenAICompatClient:
    """Exposes `.messages.create` / `.messages.parse` like the Anthropic SDK."""

    def __init__(self, api_key: str, base_url: str, max_tokens_cap: int = 8192) -> None:
        from openai import OpenAI

        self._client = OpenAI(api_key=api_key, base_url=base_url, max_retries=1)
        self.messages = _Messages(self._client, max_tokens_cap)


def paranine_client() -> OpenAICompatClient:
    key = os.getenv("PARANINE_API_KEY", "").strip()
    if not key:
        raise RuntimeError("PARANINE_API_KEY is not set")
    base = os.getenv("PARANINE_BASE_URL", DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL
    return OpenAICompatClient(api_key=key, base_url=base)

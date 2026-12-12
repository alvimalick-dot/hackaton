"""Manual, bounded tool-use loop with step emission (8.4)."""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Protocol

from sentinel_investigator.llm import RefusalError
from sentinel_investigator.prompts import BUDGET_MESSAGE, NUDGE_MESSAGE, START_MESSAGE, system_prompt
from sentinel_investigator.tools import TOOL_DEFINITIONS, ToolHandler

log = logging.getLogger(__name__)

FINAL_TOOL = "submit_report"
EXTRA_TURNS = 3  # turns allowed beyond the tool budget (nudges, final submit)


class ToolBudgetError(RuntimeError):
    pass


class MessageClient(Protocol):
    def create_message(self, **kwargs: Any) -> Any: ...


def _block_type(block: Any) -> str | None:
    return block.get("type") if isinstance(block, dict) else getattr(block, "type", None)


def _attr(block: Any, name: str) -> Any:
    return block.get(name) if isinstance(block, dict) else getattr(block, name)


def run_tool_loop(client: MessageClient, handler: ToolHandler, *, model: str, effort: str,
                  max_tool_calls: int, timeout_s: float,
                  emit: Any) -> tuple[dict[str, Any], dict[str, int]]:
    """Run until the model calls submit_report. Returns (draft, usage).

    Raises RefusalError, TimeoutError or ToolBudgetError; the caller falls back to rules-only.
    """
    system = system_prompt(max_tool_calls)
    messages: list[dict[str, Any]] = [{"role": "user", "content": START_MESSAGE}]
    usage = {"input_tokens": 0, "output_tokens": 0, "llm_calls": 0, "tool_calls": 0}
    started = time.monotonic()
    planned = nudged = budget_noted = False

    for _ in range(max_tool_calls + EXTRA_TURNS):
        remaining = timeout_s - (time.monotonic() - started)
        if remaining <= 0:
            raise TimeoutError("investigation exceeded its time budget")
        response = client.create_message(model=model, system=system, tools=TOOL_DEFINITIONS,
                                         messages=messages, effort=effort, timeout_s=remaining)
        usage["llm_calls"] += 1
        u = getattr(response, "usage", None)
        usage["input_tokens"] += getattr(u, "input_tokens", 0) or 0
        usage["output_tokens"] += getattr(u, "output_tokens", 0) or 0
        if response.stop_reason == "refusal":
            raise RefusalError("model declined to analyse the incident")

        content = list(response.content)
        text = " ".join(_attr(b, "text") for b in content if _block_type(b) == "text").strip()
        if text and not planned:
            emit("plan", "Investigation plan", text[:1500], {})
            planned = True
        tool_blocks = [b for b in content if _block_type(b) == "tool_use"]
        messages.append({"role": "assistant", "content": content})

        if not tool_blocks:
            if nudged:
                raise ToolBudgetError("model stopped without calling submit_report")
            nudged = True
            messages.append({"role": "user", "content": NUDGE_MESSAGE})
            continue

        results: list[dict[str, Any]] = []
        submitted: dict[str, Any] | None = None
        for block in tool_blocks:
            name, args, block_id = _attr(block, "name"), _attr(block, "input") or {}, _attr(block, "id")
            if name == FINAL_TOOL:
                submitted = dict(args)
                results.append({"type": "tool_result", "tool_use_id": block_id,
                                "content": "Report received."})
                continue
            if usage["tool_calls"] >= max_tool_calls:
                # Every tool_use must be answered, even when not executed.
                results.append({"type": "tool_result", "tool_use_id": block_id, "is_error": True,
                                "content": "Tool budget reached; call not executed."})
                continue
            usage["tool_calls"] += 1
            emit("tool_call", f"Tool: {name}", json.dumps(args)[:1500],
                 {"tool": name, "input": args})
            try:
                output, _ = handler.handle(name, args)
                is_error = False
            except Exception as exc:  # noqa: BLE001 - tool errors go back to the model as data
                log.info("tool %s failed: %s", name, exc)
                output, is_error = f"Tool error: {type(exc).__name__}: {exc}"[:500], True
            emit("tool_result", f"Result: {name}", output[:1500],
                 {"tool": name, "event_ids": handler.last_event_ids})
            result = {"type": "tool_result", "tool_use_id": block_id, "content": output}
            if is_error:
                result["is_error"] = True
            results.append(result)
        messages.append({"role": "user", "content": results})

        if submitted is not None:
            return submitted, usage
        if usage["tool_calls"] >= max_tool_calls and not budget_noted:
            messages.append({"role": "system", "content": BUDGET_MESSAGE})
            budget_noted = True

    raise ToolBudgetError("tool budget exhausted before submit_report")

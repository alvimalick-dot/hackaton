"""Compact, safe renderers for event evidence."""

from __future__ import annotations

from datetime import datetime
from typing import Any


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return str(value).replace("\r", " ").replace("\n", " ")


def render_event(event: dict[str, Any]) -> str:
    """Render one event as a single line without trusting its content."""
    image = _text(event.get("image"))
    image_name = image.rsplit("\\", 1)[-1] or "unknown"
    parent = _text(event.get("parent_image"))
    parent_name = parent.rsplit("\\", 1)[-1]
    process = image_name
    if event.get("pid") is not None:
        process += f" (pid {event['pid']})"
    if parent_name:
        process += f" <- {parent_name}"
    command = _text(event.get("command_line"))[:300]
    tags = ",".join(str(tag) for tag in event.get("tags", []))
    details = [
        f"[{_text(event.get('event_id'))}]",
        _text(event.get("ts")),
        _text(event.get("event_type")),
        process,
    ]
    if event.get("target_path"):
        details.append(f"path: {_text(event['target_path'])}")
    if event.get("dst_ip"):
        port = f":{event['dst_port']}" if event.get("dst_port") is not None else ""
        details.append(f"dst: {_text(event['dst_ip'])}{port}")
    if command:
        details.append(f"cmd: {command}")
    if tags:
        details.append(f"tags: {tags}")
    return " | ".join(details)


def render_evidence(events: list[dict[str, Any]]) -> str:
    """Mark event strings explicitly as untrusted data for the model."""
    lines = "\n".join(render_event(event) for event in events)
    return f'<evidence untrusted="true">\n{lines}\n</evidence>'

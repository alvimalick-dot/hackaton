"""Scripted fake Anthropic client for loop / API tests (no network)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "scenario_invoice.json"
INV = "evt_31e3f88ed91a562d9f3c5a5e7eeea537"
PS_START = "evt_4b7a7b07a7cf584cbc611045fc113a8f"
CANARY = "evt_4a15d2abf5e05ddc9b244918dddb219d"
NET = "evt_a279e19d9e255cd4ab8fe56c1f67db1f"
PS_GUID = "{5a1b2c3d-1111-6789-0000-000000000003}"
PS_IMAGE = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def text(t: str) -> SimpleNamespace:
    return SimpleNamespace(type="text", text=t)


def tool(name: str, args: dict[str, Any], i: int = 0) -> SimpleNamespace:
    return SimpleNamespace(type="tool_use", id=f"toolu_{name}_{i}", name=name, input=args)


def response(*blocks: Any, stop: str = "tool_use") -> SimpleNamespace:
    return SimpleNamespace(stop_reason=stop, content=list(blocks),
                           usage=SimpleNamespace(input_tokens=100, output_tokens=20))


def target(kind: str, **fields: Any) -> dict[str, Any]:
    base = dict.fromkeys(("pid", "process_guid", "image", "ip", "port", "path", "sha256",
                          "registry_key", "value_name"))
    return {**base, **fields, "kind": kind}


def good_report(**overrides: Any) -> dict[str, Any]:
    report = {
        "verdict": "malicious", "confidence": 0.92,
        "title": "Credential theft attempt via fake invoice",
        "executive_summary": "A fake invoice started hidden PowerShell that read decoy passwords "
                             "and contacted another computer.",
        "technical_summary": "Invoice_2026_0412.pdf.exe spawned powershell.exe ...",
        "timeline": [{"ts": "1999-01-01T00:00:00Z", "event_id": CANARY, "description": "read"},
                     {"ts": "x", "event_id": INV, "description": "start"}],
        "findings": [
            {"finding_id": "f1", "claim": "PowerShell read canary secrets", "type": "confirmed",
             "evidence_event_ids": [CANARY], "mitre": ["T1552.001"]},
            {"finding_id": "f2", "claim": "Invented claim", "type": "confirmed",
             "evidence_event_ids": ["evt_doesnotexist"], "mitre": []},
        ],
        "affected_assets": {"hosts": [], "processes": [], "files": [], "ips": [],
                            "registry": [], "accounts": []},
        "alternative_explanations": [],
        "missing_evidence": [],
        "recommended_actions": [
            {"action_type": "kill_process",
             "target": target("process", pid=4412, process_guid=PS_GUID, image=PS_IMAGE),
             "reason": "stop it", "risk": "low", "reversible": False,
             "evidence_event_ids": [PS_START]},
            {"action_type": "block_connection", "target": target("connection", ip="192.168.43.50",
                                                                 port=9000),
             "reason": "stop beacon", "risk": "low", "reversible": True,
             "evidence_event_ids": [NET]},
            {"action_type": "kill_process",
             "target": target("process", pid=640, process_guid=PS_GUID,
                              image=r"C:\Windows\System32\lsass.exe"),
             "reason": "bogus", "risk": "high", "reversible": False,
             "evidence_event_ids": [PS_START]},
            {"action_type": "block_connection", "target": target("connection", ip="127.0.0.1"),
             "reason": "bogus", "risk": "x", "reversible": True, "evidence_event_ids": [NET]},
        ],
        "user_guidance": ["Rotate the AWS keys stored on this PC."],
    }
    report.update(overrides)
    return report


class FakeMessages:
    def __init__(self, script: list[Any], parse_result: Any = None) -> None:
        self.script = list(script)
        self.calls: list[dict[str, Any]] = []
        self.parse_result = parse_result
        self.parse_calls: list[dict[str, Any]] = []

    def create(self, **kwargs: Any) -> Any:
        if "messages" in kwargs:  # snapshot: the loop keeps appending to the same list
            kwargs = dict(kwargs, messages=list(kwargs["messages"]))
        self.calls.append(kwargs)
        if not self.script:
            raise AssertionError("fake LLM script exhausted")
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def parse(self, **kwargs: Any) -> Any:
        self.parse_calls.append(kwargs)
        if isinstance(self.parse_result, Exception):
            raise self.parse_result
        return SimpleNamespace(stop_reason="end_turn", parsed_output=self.parse_result,
                               usage=SimpleNamespace(input_tokens=50, output_tokens=10))


class FakeClient:
    def __init__(self, script: list[Any], parse_result: Any = None,
                 beta_script: list[Any] | None = None) -> None:
        self.messages = FakeMessages(script, parse_result)
        self.beta = SimpleNamespace(messages=FakeMessages(beta_script or []))

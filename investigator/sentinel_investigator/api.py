"""investigate(): overview → tool loop → validate → verify → finalize (8.2)."""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sentinel_investigator.fallback import rules_only_report
from sentinel_investigator.llm import RefusalError, create_client, create_message, model_id
from sentinel_investigator.loop import run_tool_loop
from sentinel_investigator.tools import ToolHandler
from sentinel_investigator.types import EvidenceStore
from sentinel_investigator.validator import validate_report
from sentinel_investigator.verifier import apply_verification, verify_report

logger = logging.getLogger(__name__)


@dataclass
class InvestigatorSettings:
    provider: str = "none"
    model: str = "claude-opus-5-5"
    effort: str = "medium"
    max_tool_calls: int = 15
    timeout_s: int = 120
    lab_root: str = r"C:\SentinelLab"
    enable_verifier: bool = True


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def llm_enabled(settings: InvestigatorSettings) -> bool:
    if settings.provider == "none":
        return False
    if settings.provider == "paranine":
        return bool(os.getenv("PARANINE_API_KEY"))
    return not (settings.provider == "anthropic" and not os.getenv("ANTHROPIC_API_KEY"))


class _ClientAdapter:
    def __init__(self, client: Any) -> None:
        self.client = client

    def create_message(self, **kwargs: Any) -> Any:
        return create_message(self.client, **kwargs)


def investigate(incident_id: str, store: EvidenceStore,
                emit: Callable[[dict[str, Any]], None], settings: InvestigatorSettings,
                client: Any = None) -> dict[str, Any]:
    """Never raises: any failure emits an `error` step and returns the rules-only report.

    `client` lets tests inject a fake Messages client; normally it is built from settings.
    """
    seq = 0
    started = time.monotonic()

    def step(kind: str, title: str, content: str, data: dict[str, Any] | None = None) -> None:
        nonlocal seq
        seq += 1
        emit({"step_id": f"stp_{uuid4().hex}", "incident_id": incident_id, "seq": seq,
              "ts": _now(), "kind": kind, "title": title[:80], "content": content[:1500],
              "data": data or {}})

    def finish(report: dict[str, Any]) -> dict[str, Any]:
        report = validate_report(report, incident_id, store)
        stats = report.pop("validation_stats")
        step("validation", "Evidence validation",
             f"Checked {stats['citations']} citations: {stats['citations_valid']} valid. "
             f"Checked {stats['actions']} actions: {stats['actions_valid']} valid.",
             {"validation_notes": report["validation_notes"], **stats})
        return report

    def fallback(note: str | None) -> dict[str, Any]:
        report = rules_only_report(incident_id, store)
        if note:
            report["validation_notes"].append(note)
        step("info", "Rules-only report",
             "Built a deterministic report from the detection rules and process tree.")
        return finish(report)

    try:
        if not llm_enabled(settings):
            report = fallback(None)
        else:
            client = client or create_client(settings.provider)
            model = model_id(settings.provider, settings.model)
            handler = ToolHandler(incident_id, store,
                                  lambda kind, title, content, data: step(kind, title, content, data))
            draft, usage = run_tool_loop(
                _ClientAdapter(client), handler, model=model, effort=settings.effort,
                max_tool_calls=settings.max_tool_calls, timeout_s=settings.timeout_s,
                emit=lambda k, t, c, d: step(k, t, c, d))
            report = {
                "report_id": f"rpt_{uuid4().hex}", "incident_id": incident_id,
                "created_at": _now(), "mode": "ai", "model": settings.model,
                **draft,
                "verification": {"performed": False, "agrees": None, "issues": [],
                                 "confidence_before": None, "confidence_after": None},
                "validation_notes": [],
                "usage": {"input_tokens": usage["input_tokens"],
                          "output_tokens": usage["output_tokens"],
                          "llm_calls": usage["llm_calls"], "duration_s": 0.0},
            }
            report = finish(report)
            confidence = report["confidence"]
            report["verification"].update(confidence_before=confidence, confidence_after=confidence)
            if settings.enable_verifier:
                try:
                    result, vusage = verify_report(client, incident_id, report, store, model,
                                                   max(10, settings.timeout_s // 2))
                    report = apply_verification(report, result)
                    report["usage"]["llm_calls"] += 1
                    report["usage"]["input_tokens"] += vusage.get("input_tokens", 0)
                    report["usage"]["output_tokens"] += vusage.get("output_tokens", 0)
                    v = report["verification"]
                    step("verification", "Skeptical verification",
                         f"Reviewer {'agrees' if v['agrees'] else 'disagrees'}; confidence "
                         f"{v['confidence_before']:.2f} → {v['confidence_after']:.2f}. "
                         + " ".join(v["issues"])[:1200], v)
                except Exception as exc:  # noqa: BLE001 - verifier is optional
                    logger.warning("verifier failed for %s: %s", incident_id, type(exc).__name__)
                    report["verification"]["issues"] = [
                        f"Verifier unavailable: {type(exc).__name__}"]
                    step("verification", "Verifier unavailable",
                         "The first-pass report is kept unchanged.", report["verification"])
    except RefusalError:
        logger.warning("model refused incident %s", incident_id)
        step("error", "AI declined to analyse", "Falling back to the rules-only report.",
             {"error": "refusal"})
        report = fallback("AI declined to analyse; rules-only report generated")
    except Exception as exc:  # noqa: BLE001 - public contract: never raise to the server
        logger.exception("AI investigation failed for %s", incident_id)
        step("error", "AI investigation unavailable",
             "Falling back to the deterministic rules-only report.", {"error": type(exc).__name__})
        report = fallback(f"AI investigation failed ({type(exc).__name__}); "
                          "rules-only report generated")

    report["usage"]["duration_s"] = round(time.monotonic() - started, 2)
    step("report", "Investigation report", report.get("executive_summary", "Report ready."),
         {"report_id": report["report_id"], "verdict": report["verdict"],
          "confidence": report["confidence"]})
    return report

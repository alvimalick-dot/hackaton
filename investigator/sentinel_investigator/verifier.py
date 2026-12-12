"""Skeptical structured review of a validated report (8.7)."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

from pydantic import BaseModel, Field

from sentinel_investigator.fixture_store import _dt
from sentinel_investigator.prompts import VERIFIER_PROMPT
from sentinel_investigator.render import render_evidence
from sentinel_investigator.types import EvidenceStore

OTHER_EVENTS = 30
_REPORT_KEYS = ("verdict", "confidence", "title", "executive_summary", "technical_summary",
                "findings", "alternative_explanations", "missing_evidence")


class VerifierResult(BaseModel):
    agrees: bool
    unsupported_finding_ids: list[str]
    issues: list[str]
    benign_explanation: str | None
    missing_evidence: list[str]
    suggested_confidence: float = Field(ge=0, le=1)


def build_prompt(incident_id: str, report: dict[str, Any], store: EvidenceStore) -> str:
    bundle = store.get_incident(incident_id)
    incident = bundle.get("incident", bundle)
    cited = list(dict.fromkeys(eid for f in report.get("findings", [])
                               for eid in f.get("evidence_event_ids", [])))
    cited_events = store.get_events(cited)
    start = _dt(incident["first_seen"]) - timedelta(minutes=5)
    end = _dt(incident["last_seen"]) + timedelta(minutes=10)
    others = [e for e in store.search_events(incident["host_id"], start, end, limit=100)
              if e["event_id"] not in set(cited)][:OTHER_EVENTS]
    summary = {k: report.get(k) for k in _REPORT_KEYS}
    alerts = [{k: a.get(k) for k in ("rule_id", "severity", "title")}
              for a in bundle.get("alerts", [])]
    return (f"Incident alerts:\n<evidence untrusted=\"true\">\n{json.dumps(alerts)}\n</evidence>\n\n"
            f"Report to review:\n<evidence untrusted=\"true\">\n{json.dumps(summary, default=str)}\n"
            f"</evidence>\n\nCited events:\n{render_evidence(cited_events)}\n\n"
            f"Other incident events:\n{render_evidence(others)}")


def verify_report(client: Any, incident_id: str, report: dict[str, Any], store: EvidenceStore,
                  model: str, timeout_s: float) -> tuple[VerifierResult, dict[str, int]]:
    response = client.messages.parse(
        model=model, max_tokens=2000,
        system=[{"type": "text", "text": VERIFIER_PROMPT, "cache_control": {"type": "ephemeral"}}],
        messages=[{"role": "user", "content": build_prompt(incident_id, report, store)}],
        output_format=VerifierResult, timeout=timeout_s)
    if getattr(response, "stop_reason", None) == "refusal":
        raise RuntimeError("verifier refused")
    usage = getattr(response, "usage", None)
    tokens = {"input_tokens": getattr(usage, "input_tokens", 0) or 0,
              "output_tokens": getattr(usage, "output_tokens", 0) or 0}
    parsed = getattr(response, "parsed_output", None)
    result = parsed if isinstance(parsed, VerifierResult) else VerifierResult.model_validate(parsed)
    return result, tokens


def apply_verification(report: dict[str, Any], result: VerifierResult) -> dict[str, Any]:
    known = {f.get("finding_id") for f in report.get("findings", [])}
    for finding in report.get("findings", []):
        if finding.get("finding_id") in result.unsupported_finding_ids:
            finding["type"] = "hypothesis"
    before = report["confidence"]
    after = round(result.suggested_confidence, 2)
    report["confidence"] = after
    if not result.agrees and after < 0.5 and report.get("verdict") == "malicious":
        report["verdict"] = "suspicious"
    report["missing_evidence"] = list(dict.fromkeys(
        report.get("missing_evidence", []) + result.missing_evidence))
    issues = list(result.issues)
    flagged = [f for f in result.unsupported_finding_ids if f in known]
    if flagged:
        issues.append(f"Downgraded to hypothesis: {', '.join(flagged)}")
    if result.benign_explanation:
        issues.append(f"Plausible benign explanation: {result.benign_explanation}")
        report.setdefault("alternative_explanations", []).append({
            "explanation": result.benign_explanation,
            "assessment": "Raised by the verifier; " + ("rejected by the evidence."
                                                         if result.agrees else "still open."),
            "evidence_event_ids": []})
    report["verification"] = {"performed": True, "agrees": result.agrees, "issues": issues,
                              "confidence_before": before, "confidence_after": after}
    return report

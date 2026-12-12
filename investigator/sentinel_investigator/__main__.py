"""CLI: python -m sentinel_investigator --fixture fixtures/scenario_invoice.json [--no-llm]

Steps stream to stderr; the final Report JSON goes to stdout. Without --no-llm the provider
and model come from the environment / .env (LLM_PROVIDER, ANTHROPIC_API_KEY, LLM_MODEL ...).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sentinel_investigator.api import InvestigatorSettings, investigate, llm_enabled
from sentinel_investigator.fixture_store import FixtureStore


def _load_dotenv() -> None:
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    for candidate in (Path.cwd() / ".env", Path(__file__).resolve().parents[2] / ".env"):
        if candidate.is_file():
            load_dotenv(candidate, override=False)
            return


def settings_from_env(no_llm: bool) -> InvestigatorSettings:
    return InvestigatorSettings(
        provider="none" if no_llm else os.getenv("LLM_PROVIDER", "anthropic"),
        model=os.getenv("LLM_MODEL", "claude-opus-5-5"),
        effort=os.getenv("LLM_EFFORT", "medium"),
        max_tool_calls=int(os.getenv("LLM_MAX_TOOL_CALLS", "15")),
        timeout_s=int(os.getenv("LLM_TIMEOUT_S", "120")),
        lab_root=os.getenv("SENTINEL_LAB_ROOT", r"C:\SentinelLab"),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentinel_investigator")
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--no-llm", action="store_true", help="rules-only report, no LLM call")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    _load_dotenv()
    settings = settings_from_env(args.no_llm)
    if not args.no_llm and not llm_enabled(settings):
        sys.stderr.write("No LLM configured (LLM_PROVIDER/ANTHROPIC_API_KEY); "
                         "producing the rules-only report.\n")

    store = FixtureStore(args.fixture)
    incident_id = next((a.get("incident_id") for a in store.alerts if a.get("incident_id")),
                       store._incident_id)

    def emit(step: dict[str, Any]) -> None:
        sys.stderr.write(f"[{step['seq']:>2}] {step['kind']:<12} {step['title']}\n")

    report = investigate(incident_id, store, emit, settings)
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

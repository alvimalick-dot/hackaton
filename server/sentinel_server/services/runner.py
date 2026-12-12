"""Investigation runner: thread pool, emit → DB + WebSocket, report finalization (9.5)."""

import logging
import os
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from sentinel_shared.enums import IncidentStatus, StepKind
from sentinel_shared.ids import new_id
from sentinel_shared.models import InvestigationStep, Report
from sentinel_shared.store import EvidenceStore, InvestigateFn, InvestigatorSettings
from sentinel_shared.timeutil import utcnow

from ..context import AppContext
from ..errors import conflict
from ..models_db import ReportRow
from ..store_adapter import DbEvidenceStore
from . import actions, incidents

log = logging.getLogger(__name__)


def load_investigate_fn() -> InvestigateFn:
    from ..investigator_bridge import load

    fn = load()
    if fn is not None:
        return fn
    log.warning(
        "sentinel_investigator is not installed; investigations will fail with an error step"
    )

    def missing(
        incident_id: str,
        store: EvidenceStore,
        emit: Callable[[InvestigationStep], None],
        settings: InvestigatorSettings,
    ) -> Report:
        raise RuntimeError("investigator package (sentinel_investigator) is not installed")

    return missing


def configured_provider(ctx: AppContext) -> str:
    """Provider from settings, or 'none' when its key is missing."""
    s = ctx.settings
    provider = s.llm_provider.lower()
    if provider == "anthropic" and not s.anthropic_api_key.get_secret_value():
        provider = "none"
    if provider == "paranine" and not os.getenv("PARANINE_API_KEY"):
        provider = "none"
    return provider


def investigator_settings(ctx: AppContext) -> InvestigatorSettings:
    s = ctx.settings
    provider = configured_provider(ctx) if getattr(ctx, "ai_enabled", True) else "none"
    return InvestigatorSettings(
        provider=provider,
        model=s.llm_model,
        effort=s.llm_effort,
        max_tool_calls=s.llm_max_tool_calls,
        timeout_s=s.llm_timeout_s,
        lab_root=s.sentinel_lab_root,
        enable_verifier=True,
    )


class InvestigationRunner:
    def __init__(self, ctx: AppContext, investigate_fn: InvestigateFn | None = None) -> None:
        self.ctx = ctx
        self.investigate_fn = investigate_fn or load_investigate_fn()
        self.store = DbEvidenceStore(ctx.db, ctx.settings)
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="investigate")
        self._lock = threading.Lock()
        self._running: set[str] = set()
        self._again: set[str] = set()
        self._timers: dict[str, threading.Timer] = {}
        self._closed = False
        self.investigator_installed = (
            investigate_fn is not None or getattr(self.investigate_fn, "__name__", "") != "missing"
        )

    # --- scheduling --------------------------------------------------------------

    def schedule(self, incident_id: str, delay_s: float) -> None:
        """Start after `delay_s` (alerts arrive in bursts). Re-run later if one is running."""
        with self._lock:
            if self._closed or incident_id in self._timers:
                return
            if incident_id in self._running:
                self._again.add(incident_id)
                return
            timer = threading.Timer(delay_s, self._timer_fired, args=(incident_id,))
            timer.daemon = True
            self._timers[incident_id] = timer
        timer.start()

    def _timer_fired(self, incident_id: str) -> None:
        with self._lock:
            self._timers.pop(incident_id, None)
            if incident_id in self._running:
                self._again.add(incident_id)
                return
        self._submit(incident_id)

    def start(self, incident_id: str) -> None:
        """Manual (re-)run now; 409 when one is already running."""
        with self._lock:
            if incident_id in self._running:
                raise conflict("Investigation already running")
            timer = self._timers.pop(incident_id, None)
        if timer is not None:
            timer.cancel()
        self._submit(incident_id)

    def is_running(self, incident_id: str) -> bool:
        with self._lock:
            return incident_id in self._running

    def _submit(self, incident_id: str) -> None:
        with self._lock:
            if self._closed or incident_id in self._running:
                return
            self._running.add(incident_id)
        self._pool.submit(self._run_guarded, incident_id)

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
            timers = list(self._timers.values())
            self._timers.clear()
        for t in timers:
            t.cancel()
        self._pool.shutdown(wait=False, cancel_futures=True)

    # --- execution ---------------------------------------------------------------

    def _run_guarded(self, incident_id: str) -> None:
        try:
            self._run(incident_id)
        except Exception:
            log.exception("investigation runner crashed for %s", incident_id)
        finally:
            with self._lock:
                self._running.discard(incident_id)
                again = incident_id in self._again
                self._again.discard(incident_id)
            if again:
                self._submit(incident_id)

    def emit(self, step: InvestigationStep) -> None:
        with self.ctx.unit() as unit:
            stored = incidents.add_step(unit.session, step)
            unit.publish("investigation.step", stored)

    def _error_step(self, incident_id: str, message: str) -> None:
        self.emit(
            InvestigationStep(
                step_id=new_id("stp"),
                incident_id=incident_id,
                seq=1,
                ts=utcnow(),
                kind=StepKind.error,
                title="Investigation failed",
                content=message,
                data={},
            )
        )

    def _run(self, incident_id: str) -> None:
        with self.ctx.unit() as unit:
            inc = incidents.get_row(unit.session, incident_id)
            if not incidents.is_open(inc):
                log.info("skipping investigation of closed incident %s", inc.number)
                return
            if inc.status != IncidentStatus.investigating.value:
                inc.status = IncidentStatus.investigating.value
                inc.updated_at = utcnow()
            unit.publish("incident.updated", incidents.to_model(unit.session, inc))
            number = inc.number
        log.info("investigation of %s started", number)

        def emit(step: InvestigationStep) -> None:
            self.emit(step.model_copy(update={"incident_id": incident_id}))

        try:
            report = self.investigate_fn(
                incident_id, self.store, emit, investigator_settings(self.ctx)
            )
        except Exception as exc:
            log.exception("investigator raised for %s", number)
            self._error_step(
                incident_id, f"The investigator stopped with an error: {type(exc).__name__}."
            )
            return
        self.save_report(incident_id, report)
        log.info(
            "investigation of %s finished: %s %.2f", number, report.verdict.value, report.confidence
        )

    def save_report(self, incident_id: str, report: Report) -> None:
        report = report.model_copy(update={"incident_id": incident_id})
        now = utcnow()
        with self.ctx.unit() as unit:
            s = unit.session
            inc = incidents.get_row(s, incident_id)
            if s.get(ReportRow, report.report_id) is not None:
                report = report.model_copy(update={"report_id": new_id("rpt")})
            s.add(
                ReportRow(
                    report_id=report.report_id,
                    incident_id=incident_id,
                    created_at=report.created_at,
                    full=report.model_dump(mode="json"),
                )
            )
            new_actions = actions.create_from_report(s, inc, report.recommended_actions, now)
            inc.verdict = report.verdict.value
            inc.confidence = report.confidence
            inc.summary = report.executive_summary
            inc.title = report.title
            inc.report_id = report.report_id
            if inc.status == IncidentStatus.investigating.value:
                inc.status = IncidentStatus.awaiting_approval.value
            inc.updated_at = now
            unit.publish(
                "report.ready",
                {
                    "incident_id": incident_id,
                    "report_id": report.report_id,
                    "verdict": report.verdict.value,
                    "confidence": report.confidence,
                },
            )
            for a in new_actions:
                unit.publish("action.updated", a)
            unit.publish("incident.updated", incidents.to_model(s, inc))

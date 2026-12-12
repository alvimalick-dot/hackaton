---
name: sentinel-testing
description: How to test each SENTINEL AI component. Use after finishing any milestone and before pushing.
---

# SENTINEL testing

Every milestone in a role section has a "Test" column. A milestone is done only when that test passes and you have shown the output to your human.

## Python packages (agent, investigator, server, shared)
- `pytest -q` from the package folder; tests live in `<package>/tests/`.
- Use `fixtures/scenario_invoice.json` for realistic data. Never call the real LLM in default tests; mark live tests `@pytest.mark.live` (skipped unless `-m live`).
- Investigator: fake LLM with scripted responses for loop tests; validator tests with bad event IDs and forbidden actions; prompt-injection test.
- Server: FastAPI `TestClient`; temp SQLite file per test; cover auth (401), dedupe, grouping, status machine, approve → command → result → undo.
- Agent: normalizer tests on real Sysmon XML samples saved in `agent/tests/samples/`; rule tests on fixture events; safety tests (protected process, protected path, server IP) with `SENTINEL_DRY_RUN=true`.

## Dashboard
- `npm run lint`, `npm run build`, then the manual checklist in `docs/10-dashboard.md` §10.8 in mock mode and live mode.
- Optional: drive the UI with Playwright (see `webapp-testing` in anthropics/skills).

## End-to-end
- Integrator runs `docs/13-integration.md` §13.4 at checkpoints C3–C5 and fills the acceptance matrix.

## Reporting
- Report: tests run, pass/fail counts, anything skipped and why. Never claim a test passed without running it.

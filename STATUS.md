# SENTINEL AI — Status board

## Acceptance matrix (integrator) — see docs/13-integration.md §13.5
| # | Capability | Owner | C4 | C5 |
|---|---|---|---|---|
| A1–A5 | Agent | P1 | partial (unit + HTTP wire; no live Sysmon) | |
| B1–B5 | Backend | P3 | yes (API end-to-end) | |
| C1–C5 | Investigator | P2 | yes (rules-only + live AI via Paranine; verifier intermittent) | |
| D1–D4 | Dashboard | P4 | yes (lint + build + scripted Edge click-through) | |
| E1–E3 | Lab, benchmark, demo | Integrator | demo yes (fixture + simulator); benchmark/live lab not run | |

## Person 1 — Agent            updated: 2026-12-12
Done:
- Full agent package under `agent/`: config/state, HTTP client, pywin32 collector
  (Sysmon + Security), normalizer (Sysmon 1/3/5/11/13/22/23/26 + Security 4663),
  rules R-001..R-007 with 5-minute dedupe and allowlist, shipper (batch 500,
  retry/backoff, JSONL spool), safety + reversible actions (kill/block/quarantine/
  remove-persistence + undo), command long-poll, status line, `__main__` wiring.
- `agent/sysmon/sentinel-sysmon.xml`, `agent/scripts/setup-canary.ps1`,
  `agent/scripts/install-agent.ps1`.
- Adapted to P3's authoritative `sentinel_shared`: request/response envelopes now come
  from `sentinel_shared.api` (`EventBatch*`, `AlertBatch*`, `AllowlistResponse`),
  core models from `sentinel_shared.models`; allowlist parsed via `AllowlistResponse`.
- Tests: 31 passing (`pytest -q`), `ruff check` clean. Includes `test_api_client.py`
  (httpx MockTransport) pinning paths, headers and wire bodies, plus a live HTTP smoke
  against the running server (register/heartbeat/events/alerts/allowlist) — passed.
- Earlier bootstrap `shared/` + `fixtures/` was replaced by P3's authoritative versions.
Doing: —
Blocked:
- Live end-to-end run (M7) needs Sysmon, an Admin terminal and a reachable server;
  not available on this machine.
- Repo `main` still has 0 commits; commit/push not done (needs OK + GitHub credentials).
Next:
- On the Windows lab host: install Sysmon config, run as Admin, verify canary ->
  alert -> approve kill/block -> receiver stops -> undo.

## Person 2 — Investigator     updated: 2026-12-12 (M2–M4 completed by P3's AI on request)
Done: M1 FixtureStore/render/tool handlers.
- M2 fallback: 8.8 actions (kill topmost shell/user-writable process, block R-004 ip:port,
  remove R-006 Run values, quarantine user-writable root image), plain-language summary + guidance,
  timeline incl. process tree. Fixture -> malicious 0.6, 3 actions, passes shared Report contract.
- M3 loop: every tool_use answered, budget -> mid-conversation system message, text-only nudge,
  tool errors returned as is_error, timeout, refusal -> beta fallbacks retry -> RefusalError,
  correct usage counting. Fake-LLM tests (tests/fakes.py).
- M4 prompts: full 8.6 prompt with budget N and action rules; strict submit_report action schema;
  all event/alert payloads wrapped in <evidence untrusted>; CLI live mode (reads .env).
- Validator: §7.8 shell exception (powershell killable), HKU\<SID> Run keys, citation counts step,
  timeline ts from events. Verifier: usage, benign explanation -> alternative_explanations.
- 23 tests green (1 live test skipped), prompt-injection + bogus-action tests included.
- Live AI verified with provider `paranine` (OpenAI-compatible adapter `openai_compat.py`,
  model paranine/qwen4-35b-a3b): malicious 0.92–0.93, 15/15 citations valid, 5 valid actions,
  verifier ran once (lowered confidence 0.92 -> 0.70), once returned non-JSON.
Blocked: no ANTHROPIC_API_KEY -> Claude path not live-tested.
Next: optional `pytest -m live` once a Claude key exists.

## Person 3 — Backend          updated: 2026-12-12
Done:
- M0 shared/ + fixtures/scenario_invoice.json (13 tests green).
- M1–M7 server/: all 6.4 endpoints + /ws, grouping/scope/status machine, graph + timeline, runner,
  actions/commands/expiry/undo, 6.6 re-validation (422), overview/hosts/feedback/lab/dev loader.
- Integrated real sentinel_investigator via server/sentinel_server/investigator_bridge.py
  (investigator uses dicts; bridge converts to/from shared models). Fixture -> real rules-only
  report -> steps -> awaiting_approval works. 41 server tests green, ruff clean.
Doing: —
Blocked: nothing on server side.
Next: retest with ANTHROPIC_API_KEY (AI mode) and against the real agent.
- Server + investigator end-to-end: fixture -> report with 3 actions -> all pass server 6.6 -> commands.
Notes: server re-numbers step `seq` (re-runs append); re-run supersedes undecided proposals;
  server IP auto-detected (optional `SENTINEL_SERVER_IP`); POST /dev/load-fixture -> `{ok, incident_ids}`.

## Person 4 — Dashboard        updated: 2026-12-12 (built by P3's AI on request, demo-focused)
Done: Overview (KPIs, severity bar, recent incidents, hosts), Incidents list (filters, search,
  paging), Hosts, Incident detail (live investigation stream, timeline, React Flow + dagre attack
  graph, evidence table, report + print, executive summary, response panel with
  approve-confirm / reject / undo), evidence drawer for every event ID, WS live updates + toasts,
  "Simulate attack" button (POST /dev/load-fixture?fresh=true). `npm run build` + `npm run lint` clean.
  E2E checked via API with server + lab/demo_agent.py: load -> report -> approve 3 -> contained -> undo.
Doing: —
AI: provider `paranine` (OpenAI-compatible, investigator/openai_compat.py adapter; model paranine/qwen4-35b-a3b). Live tested: ~2 min, 19–27 steps, malicious 0.93, 5 actions. Verifier sometimes returns non-JSON -> shown as 'Verifier unavailable'.
Switch: dev-only GET/POST /api/v1/dev/ai-mode (NOT in contract) + top-bar toggle Rules-only <-> AI.
Browser: scripted Edge click-through passed (overview, 5 incident tabs, evidence drawer,
  approve -> contained -> undo, incidents, hosts). It found and fixed 2 bugs: tab switch crash
  (effect returned a Promise from scrollIntoView) and replay reusing process GUIDs (actions
  failed validation). Screenshots in docs/screenshots/.
Next: mock mode (NEXT_PUBLIC_MOCK) not built.
Note: lab/demo_agent.py is a SIMULATOR (no real actions) for demos without the Windows agent.
  server dev loader got `fresh=true` (new IDs, timestamps -> now, resolves host's open incidents).

## Integrator                  updated: 2026-12-12
Checkpoints: C0 [x] C1 [x] C2 [x] C3 [x] C4 [ ] C5 [ ]
- C0: all four role folders assembled into this repo (shared -> server -> investigator ->
  agent -> dashboard); ARTIFACTS: `python -c "import sentinel_shared"` + fixture validates.
- C1/C2/C3 evidence (uvicorn on :8010, dev DB, rules-only):
  fixture `scenario_invoice` + `fresh=true` -> 5 alerts -> `INC-0001` (malicious 0.6,
  3 validated actions, report/steps persisted).
  approve `block_connection` -> command delivered -> result success -> incident `contained`;
  undo -> undo command delivered -> success -> action `undone`; reject `kill_process`;
  approve `quarantine_file` -> `succeeded`; timeline 7, graph 8 nodes/7 edges, events 7;
  feedback `false_positive` + allow(path) -> agent allowlist returns 1 item.
  Agent's own HTTP client live: register -> heartbeat -> event batch -> alert batch -> incident.
- Suites: shared 13, server 42, investigator 23 (+1 live skipped), agent 31; `ruff check` clean
  in all four; dashboard `npm run lint` + `npm run build` clean.
- `.gitignore` now ignores `*.egg-info/`.
- Not verified here: live Sysmon/Security 4663 collection, Claude AI path,
  C4 benign set + benchmark + S1–S3 on real hosts.
- Submission prep: README rewritten for judges (screenshots, demo, limitations),
  .env.example documents Paranine, investigator depends on `openai`.
Next: run the C4 script on the three lab laptops, then commit/push (needs credentials + OK).

## Later (ideas, not now)

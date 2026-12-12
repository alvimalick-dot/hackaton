# 9. Person 3: Backend (`/shared`, `/fixtures`, `/server`)

**Goal:** the central FastAPI server. It receives events and alerts from agents, groups alerts into incidents, runs the investigator, builds the attack graph and timeline, manages the approval → command → result lifecycle, and pushes live updates to the dashboard.

**You go first:** `shared/` and `fixtures/` must be pushed within **45 minutes** of the start. Everyone else depends on them.

## 9.1 Prerequisites

Base tools (5.2), venv with server row (5.3), firewall 8000 (5.6), `.env` from `.env.example`.

## 9.2 Milestone 0 (first 45 minutes): contracts package and fixture

1. `shared/sentinel_shared/enums.py`: every enum in 6.2 as `str, Enum`.
2. `shared/sentinel_shared/models.py`: every model in 6.3 as Pydantic v2 models; datetimes timezone-aware, serialized with `Z`; `model_config = ConfigDict(extra="forbid")` for inbound models.
3. `shared/sentinel_shared/ids.py`: `new_id(prefix)`.
4. `fixtures/scenario_invoice.json` from the table in 6.8, validated by loading it through the models.
5. Push to `feat/shared`, tell the integrator to merge into `main`, tell the team to pull.

## 9.3 Module layout

```
server/sentinel_server/
  main.py            FastAPI app, CORS, routers, startup (DB init, background loops), /ws
  config.py          pydantic-settings from .env
  db.py              SQLAlchemy engine (SQLite, WAL, check_same_thread=False), session helper
  models_db.py       tables from 6.7
  routers/ agents.py, events.py, incidents.py, actions.py, hosts.py, overview.py, lab.py, dev.py, health.py
  services/
    ingest.py        event batch insert (dedupe on host+source+record_id), alert insert
    incidents.py     grouping, status transitions, scope computation, numbering
    runner.py        investigation runner (thread pool), emit → DB + WebSocket
    graph.py         IncidentGraph (NetworkX), timeline
    actions.py       approve/reject/undo, re-validation (6.6), command creation, results, expiry
    hosts.py         online/offline status, risk
  store_adapter.py   EvidenceStore implementation over the DB (8.2)
  ws.py              WebSocket hub (connect, broadcast, ping)
server/tests/
```

Run: `uvicorn sentinel_server.main:app --host 0.0.0.0 --port 8000 --reload` (no `--reload` during the demo).

## 9.4 Incident logic

**Grouping:** when an alert arrives for host H, attach it to the most recent incident on H whose status is not `resolved`/`false_positive` and whose `last_seen` is within `SENTINEL_INCIDENT_WINDOW_MIN` (10) of the alert ts. Otherwise create a new incident (`INC-0001`…). Update `severity = max`, `alert_count`, `first_seen`, `last_seen`, `title` (title of the highest-severity alert until a report exists, then the report title), `primary_process_guid` (process of the first high/critical alert).

**Incident scope** (used by graph, timeline, events list and validation): the set of processes = every alert's `process_guid` + their descendants (any depth) + ancestors (up to 3 levels); scope events = events of those processes in `[first_seen − 5 min, last_seen + 10 min]`, plus the trigger events.

**Status machine:**

```
 new ──(investigation starts)──▶ investigating ──(report saved)──▶ awaiting_approval
 awaiting_approval ──(≥1 action succeeded and none pending)──▶ contained
 any open status ──(admin)──▶ resolved | false_positive
 awaiting_approval/contained ──(new high/critical alert joins)──▶ investigating (re-run)
```

**Auto-investigation:** with `SENTINEL_AUTO_INVESTIGATE=true`, start the investigation **5 seconds after** the incident's first alert (alerts arrive in bursts; wait for them). Never run two investigations of the same incident at once (409 on manual re-run). Thread pool of 2 workers.

## 9.5 Investigation runner

- Calls `sentinel_investigator.investigate(incident_id, DbEvidenceStore, emit, settings)` in the thread pool.
- `emit(step)`: insert into `investigation_steps`, then broadcast `investigation.step` via the hub using `asyncio.run_coroutine_threadsafe(hub.broadcast(...), loop)`.
- On return: save the report, create `actions` rows (status `proposed`) from `recommended_actions`, update incident (verdict, confidence, summary = executive_summary, title, report_id, status), broadcast `report.ready` and `incident.updated`.
- Store `mean_time_to_report_s` = report.created_at − incident.created_at (for the overview).

## 9.6 Actions and commands

- **Approve:** re-validate with 6.6 against DB evidence and current server IP; on failure 422 with the reason. Create a `Command(kind=execute)`, action → `approved`. When the agent fetches it → command `delivered`, action `sent`.
- **Result:** success → action `succeeded` (+ `undo_data`, `executed_at`), failure → `failed` with message. Re-evaluate incident status (contained?). Broadcast `action.updated` + `incident.updated`.
- **Undo:** only if `reversible` and status `succeeded`; create `Command(kind=undo, undo_data=...)`, action `undo_requested` → `undone` / `undo_failed`.
- **Expiry:** background loop every 5 s: pending/delivered commands past `expires_at` → `expired`, action → `failed` ("agent did not respond").
- **Long-poll:** `GET /agents/{host_id}/commands?wait=10` checks every 0.5 s up to `wait` seconds; returns as soon as commands exist.

## 9.7 Graph and timeline (`graph.py`)

- Nodes: host; each process in scope (label = basename + pid, severity = highest alert severity on that process); files (file_create, file_access, file_delete, quarantine targets); IPs (network_connect); domains (dns_query); registry keys (registry_set).
- Edges: process→process `spawned` (process_start); process→file `accessed`/`created`/`deleted`; process→ip `connected`; process→domain `resolved`; process→registry `modified`. Edge carries `ts` and `event_id`. Merge duplicate edges (keep first ts, list event_ids in node data).
- Limit to 150 nodes (drop lowest-severity leaf nodes first).
- Timeline: every scope event as `TimelineEntry`, `summary` generated by a small formatter (e.g. "powershell.exe opened passwords.txt"), `in_report=true` if the report timeline cites it.

## 9.8 Other endpoints

- Host status: `online` if `last_seen` ≤ 30 s ago; background loop broadcasts `host.updated` on change.
- Overview: counts from DB (6.4).
- Feedback: `false_positive` sets incident status `false_positive` and, when `allow_kind`/`allow_value` given, it becomes part of `GET /agents/{host_id}/allowlist`.
- Lab runs: store and list JSON results posted by the benchmark runner.
- Dev fixture loader (`SENTINEL_ENV=dev` only): registers the fixture host, inserts events and alerts through the **same** ingest services, so it triggers grouping and investigation exactly like a real agent.
- CORS: origins from `SENTINEL_CORS_ORIGINS`.
- Errors: global exception handler returning the 6.1 error shape; never leak stack traces.

## 9.9 Milestones

| # | Milestone | Time | Test |
|---|---|---|---|
| M0 | shared + fixtures (9.2) | 45 m | fixture loads through models |
| M1 | app skeleton, config, DB, health | 30 m | `GET /api/v1/health` |
| M2 | agent endpoints: register, heartbeat, events, alerts (token check) | 60 m | dedupe test; 401 without token |
| M3 | incidents: grouping, scope, read endpoints, pagination, filters | 60 m | fixture → 1 incident, 5 alerts |
| M4 | graph + timeline | 45 m | fixture graph has Invoice→powershell→canary files + IP |
| M5 | runner + WebSocket + store_adapter (with `LLM_PROVIDER=none` first) | 60 m | fixture → report (rules_only) → steps over WS |
| M6 | actions + commands + expiry + undo | 45 m | approve → poll returns command → result → contained |
| M7 | overview, hosts status, feedback, lab runs, dev loader | 30 m | dashboard overview renders |

## 9.10 Done checklist

- [ ] Fixture load produces incident, steps streamed live, report, proposed actions.
- [ ] With a real key, the AI report replaces rules-only.
- [ ] Approve/undo full cycle works against a real agent.
- [ ] Invalid action approve (e.g. tampered target) returns 422.
- [ ] All endpoints in 6.4 implemented with the exact shapes; OpenAPI at `/docs` matches.
- [ ] `ruff check` clean, `pytest` green.

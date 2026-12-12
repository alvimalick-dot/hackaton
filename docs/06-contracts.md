# 6. Shared contracts

**This is the most important section.** Four people build four parts at the same time. They fit together only if everyone uses exactly these names, fields, types and endpoints. Person 3 turns this section into `shared/sentinel_shared/` (Pydantic v2) in the first 45 minutes; Person 4 mirrors it in `dashboard/src/lib/contracts.ts`. **Nobody changes a contract without the integrator.**

## 6.1 Conventions

| Item | Rule |
|---|---|
| IDs | `<prefix>_<uuid4 hex>` e.g. `evt_3f2a...`. Prefixes: `host_`, `evt_`, `alr_`, `inc_`, `stp_`, `rpt_`, `act_`, `cmd_`, `fb_`, `run_` |
| Incident number | Human-readable `INC-0001`, sequential, assigned by server |
| Timestamps | UTC ISO-8601 with milliseconds and `Z`: `2026-12-13T10:15:30.123Z`. Python: timezone-aware `datetime` |
| JSON field names | `snake_case` everywhere, also in TypeScript |
| Nullable | Optional fields are `null` (not missing) in JSON output |
| Paths | Windows paths as plain strings with backslashes; compare case-insensitively |
| Errors | `{"error": {"code": "not_found", "message": "Incident not found", "details": {}}}` with matching HTTP status |
| Pagination | Request `?page=1&page_size=25`; response `{"items": [...], "total": 123, "page": 1, "page_size": 25}` |
| Auth | Agent endpoints require header `X-Sentinel-Agent-Token: <SENTINEL_AGENT_TOKEN>`. Dashboard endpoints: no auth in MVP (LAN only) |
| API prefix | `/api/v1` |

## 6.2 Enums

| Enum | Values |
|---|---|
| `EventType` | `process_start`, `process_end`, `network_connect`, `dns_query`, `file_create`, `file_delete`, `file_access`, `registry_set` |
| `EventSource` | `sysmon`, `security`, `agent` |
| `Severity` | `info`, `low`, `medium`, `high`, `critical` (order matters; numeric 0–4) |
| `IncidentStatus` | `new`, `investigating`, `awaiting_approval`, `contained`, `resolved`, `false_positive` |
| `Verdict` | `malicious`, `suspicious`, `benign`, `inconclusive` |
| `ActionType` | `kill_process`, `block_connection`, `quarantine_file`, `remove_persistence` |
| `ActionStatus` | `proposed`, `approved`, `rejected`, `sent`, `succeeded`, `failed`, `undo_requested`, `undone`, `undo_failed` |
| `CommandKind` | `execute`, `undo` |
| `CommandStatus` | `pending`, `delivered`, `succeeded`, `failed`, `expired` |
| `StepKind` | `plan`, `tool_call`, `tool_result`, `hypothesis`, `validation`, `verification`, `report`, `info`, `error` |
| `FindingType` | `confirmed`, `hypothesis` |
| `ReportMode` | `ai`, `rules_only` |
| `HostStatus` | `online`, `offline` (offline when no heartbeat for 30 s) |
| `NodeType` | `host`, `process`, `file`, `ip`, `domain`, `registry`, `user` |
| `EdgeType` | `spawned`, `accessed`, `created`, `deleted`, `connected`, `resolved`, `modified` |

## 6.3 Core models

### NormalizedEvent
| Field | Type | Notes |
|---|---|---|
| `event_id` | str | assigned by agent |
| `host_id` | str | |
| `ts` | datetime | event time from Windows (UtcTime / TimeCreated) |
| `source` | EventSource | |
| `source_event_id` | int | Sysmon ID (1, 3, 11, 13, 22, 23, 26, 5) or 4663 |
| `record_id` | int | Windows EventRecordID (dedupe key with host + source) |
| `event_type` | EventType | |
| `process_guid` | str \| null | Sysmon ProcessGuid; for 4663 resolved by agent (7.5) |
| `pid` | int \| null | |
| `image` | str \| null | full path of the acting process |
| `command_line` | str \| null | |
| `user` | str \| null | `DOMAIN\user` |
| `integrity_level` | str \| null | |
| `parent_process_guid` / `parent_pid` / `parent_image` / `parent_command_line` | str/int/str/str \| null | process_start only |
| `target_path` | str \| null | file path or registry key path |
| `registry_value` | str \| null | registry data (registry_set) |
| `dst_ip` / `dst_port` / `dst_hostname` / `protocol` | str/int/str/str \| null | network_connect |
| `dns_query` / `dns_results` | str \| null | dns_query |
| `sha256` | str \| null | from Sysmon Hashes when present |
| `tags` | list[str] | rule IDs that matched this event, e.g. `["R-001"]` |
| `raw` | dict | original key fields (max 4 KB serialized) |

### Alert
| Field | Type | Notes |
|---|---|---|
| `alert_id` | str | agent-assigned |
| `host_id` | str | |
| `rule_id` | str | `R-001` … `R-007` |
| `rule_name` | str | |
| `severity` | Severity | |
| `ts` | datetime | time of the triggering event |
| `title` | str | short, human readable |
| `description` | str | one or two sentences |
| `mitre` | list[str] | e.g. `["T1059.001"]` |
| `trigger_event_ids` | list[str] | at least one |
| `process_guid` | str \| null | main process involved |
| `incident_id` | str \| null | set by server |

### Host
`host_id`, `hostname`, `label`, `os_version`, `ip`, `agent_version`, `first_seen`, `last_seen`, `status` (HostStatus), `open_incidents` (int), `max_severity` (Severity | null).

### Incident
`incident_id`, `number`, `host_id`, `host_label`, `title`, `severity`, `status`, `verdict` (null until report), `confidence` (float 0–1 | null), `summary` (null until report), `primary_process_guid`, `alert_count`, `first_seen`, `last_seen`, `created_at`, `updated_at`, `report_id` (null until report).

### InvestigationStep
`step_id`, `incident_id`, `seq` (int, 1..n), `ts`, `kind` (StepKind), `title` (short, ≤ 80 chars), `content` (markdown, ≤ 1,500 chars), `data` (dict: e.g. `{"tool": "get_process_tree", "input": {...}, "event_ids": [...]}`).

### ActionTarget
`kind` (`process` | `connection` | `file` | `registry`), plus by kind:
- process: `pid`, `process_guid`, `image`
- connection: `ip`, `port` (int | null)
- file: `path`, `sha256` (null ok)
- registry: `registry_key`, `value_name`

### ProposedAction (inside Report)
`action_type`, `target` (ActionTarget), `reason`, `risk` (what this could break), `reversible` (bool), `evidence_event_ids` (list[str]).

### Action (server-side lifecycle)
`action_id`, `incident_id`, `host_id`, `action_type`, `target`, `reason`, `risk`, `reversible`, `evidence_event_ids`, `status` (ActionStatus), `created_at`, `decided_at`, `decided_by`, `executed_at`, `result_message`, `undo_data` (dict | null, from agent).

### Command (server → agent)
`command_id`, `host_id`, `action_id`, `kind` (CommandKind), `action_type`, `target`, `undo_data` (dict | null, for undo), `created_at`, `expires_at` (created + 2 min), `status`.

### CommandResult (agent → server)
`command_id`, `success` (bool), `message` (str), `undo_data` (dict | null), `executed_at`.

`undo_data` per action: block_connection → `{"rule_name": "SENTINEL-act_..."}`; quarantine_file → `{"original_path": ..., "quarantine_path": ..., "sha256": ...}`; remove_persistence → `{"registry_key": ..., "value_name": ..., "value_data": ..., "value_type": ...}`; kill_process → `null` (not reversible).

### Report
| Field | Type | Notes |
|---|---|---|
| `report_id`, `incident_id`, `created_at` | | |
| `mode` | ReportMode | `ai` or `rules_only` |
| `model` | str \| null | LLM model ID used |
| `verdict` | Verdict | |
| `confidence` | float 0–1 | after verification |
| `title` | str | e.g. "Credential theft attempt via fake invoice" |
| `executive_summary` | str | 2–4 plain-language sentences for the IT admin |
| `technical_summary` | str | analyst-level paragraph |
| `timeline` | list[{`ts`, `event_id`, `description`}] | chronological |
| `findings` | list[{`finding_id`, `claim`, `type` (FindingType), `evidence_event_ids`, `mitre`}] | every finding ≥ 1 evidence ID |
| `affected_assets` | {`hosts`: [str], `processes`: [{`process_guid`, `pid`, `image`}], `files`: [str], `ips`: [str], `registry`: [str], `accounts`: [str]} | |
| `alternative_explanations` | list[{`explanation`, `assessment`, `evidence_event_ids`}] | what else it could be and why rejected/open |
| `missing_evidence` | list[str] | what would raise confidence |
| `recommended_actions` | list[ProposedAction] | validated (6.6) |
| `user_guidance` | list[str] | plain steps, e.g. "Change the AWS keys stored on this PC" |
| `verification` | {`performed`, `agrees`, `issues`: [str], `confidence_before`, `confidence_after`} | |
| `validation_notes` | list[str] | what the validator removed and why |
| `usage` | {`input_tokens`, `output_tokens`, `llm_calls`, `duration_s`} | |

### Graph and timeline (server-computed views)
- `IncidentGraph`: `{"nodes": [{"id", "type" (NodeType), "label", "severity" | null, "event_ids": [...], "data": {}}], "edges": [{"id", "source", "target", "type" (EdgeType), "ts", "event_id"}]}`. Node IDs: `proc:<process_guid>`, `file:<lowercased path>`, `ip:<ip>`, `dom:<name>`, `reg:<lowercased key>`, `host:<host_id>`.
- `TimelineEntry`: `{"ts", "event_id", "event_type", "summary", "severity" | null, "rule_ids": [...], "in_report": bool}`.

### Feedback
`feedback_id`, `incident_id`, `kind` (`false_positive` | `confirmed`), `allow_kind` (`image` | `ip` | `path` | null), `allow_value` (str | null), `note`, `created_at`.

## 6.4 REST API

### Agent-facing (header `X-Sentinel-Agent-Token` required)

| Method & path | Body → Response |
|---|---|
| `POST /api/v1/agents/register` | `{hostname, label, os_version, ip, agent_version}` → `{host_id}` (same hostname returns the same host_id) |
| `POST /api/v1/agents/heartbeat` | `{host_id, ip}` → `{ok: true, server_time}` |
| `POST /api/v1/events/batch` | `{host_id, events: [NormalizedEvent]}` (≤ 500) → `{accepted, duplicates}` |
| `POST /api/v1/alerts` | `{host_id, alerts: [Alert]}` → `{accepted, incident_ids: [...]}` |
| `GET /api/v1/agents/{host_id}/commands?wait=10` | long-poll up to 10 s → `{commands: [Command]}`; marks them `delivered` |
| `POST /api/v1/commands/{command_id}/result` | CommandResult → `{ok: true}` |
| `GET /api/v1/agents/{host_id}/allowlist` | → `{items: [Feedback]}` (agent refreshes every 60 s) |

### Dashboard-facing

| Method & path | Response |
|---|---|
| `GET /api/v1/health` | `{status: "ok", llm_provider, llm_available, db: "ok", version}` |
| `GET /api/v1/overview` | `{hosts_total, hosts_online, incidents_open, incidents_by_severity: {...}, actions_pending, mean_time_to_report_s, recent_incidents: [Incident] (5)}` |
| `GET /api/v1/hosts` | `{items: [Host]}` |
| `GET /api/v1/hosts/{host_id}` | `Host` + `{recent_incidents: [Incident]}` |
| `GET /api/v1/incidents?status=&severity=&host_id=&q=&sort=-created_at&page=&page_size=` | paginated `Incident` |
| `GET /api/v1/incidents/{id}` | `Incident` + `{alerts: [Alert], actions: [Action]}` |
| `GET /api/v1/incidents/{id}/steps?after_seq=0` | `{items: [InvestigationStep]}` |
| `GET /api/v1/incidents/{id}/timeline` | `{items: [TimelineEntry]}` |
| `GET /api/v1/incidents/{id}/graph` | `IncidentGraph` |
| `GET /api/v1/incidents/{id}/events?event_type=&page=&page_size=` | paginated `NormalizedEvent` |
| `GET /api/v1/incidents/{id}/report` | `Report` (404 until ready) |
| `POST /api/v1/incidents/{id}/investigate` | re-run investigation → `{ok: true}` (409 if running) |
| `POST /api/v1/incidents/{id}/status` | `{status, note}` → `Incident` (allowed: resolved, false_positive) |
| `POST /api/v1/incidents/{id}/feedback` | Feedback fields → `Feedback` |
| `POST /api/v1/actions/{id}/approve` | `{decided_by}` → `Action` (creates Command) |
| `POST /api/v1/actions/{id}/reject` | `{decided_by, note}` → `Action` |
| `POST /api/v1/actions/{id}/undo` | `{decided_by}` → `Action` (409 if not reversible or not succeeded) |
| `GET /api/v1/events/{event_id}` | `NormalizedEvent` |
| `GET /api/v1/lab/runs` / `POST /api/v1/lab/runs` | benchmark results list / store a run (`{run_id, started_at, results: [...]}`) |
| `POST /api/v1/dev/load-fixture?name=scenario_invoice` | dev only (`SENTINEL_ENV=dev`): loads fixture as if an agent sent it |

## 6.5 WebSocket `/ws` (server → dashboard)

Every message: `{"type": "<type>", "ts": "<iso>", "data": {...}}`.

| type | data |
|---|---|
| `hello` | `{server_version}` on connect |
| `host.updated` | `Host` |
| `incident.created` | `Incident` |
| `incident.updated` | `Incident` |
| `investigation.step` | `InvestigationStep` |
| `report.ready` | `{incident_id, report_id, verdict, confidence}` |
| `action.updated` | `Action` |

The dashboard re-fetches REST data when it reconnects. The server sends a `ping` text frame every 20 s.

## 6.6 Action allowlist and validation rules (shared by investigator, server, agent)

An action is valid only if **all** hold:
1. `action_type` ∈ ActionType.
2. kill_process: `process_guid` appears in the incident's evidence; image not in protected list (7.8).
3. block_connection: `ip` appears in a `network_connect` event of the incident; not loopback, not `0.0.0.0`, not the SENTINEL server IP (unless `port` set and `port` ≠ 8000), not the host's gateway/DNS.
4. quarantine_file: `path` appears in evidence (image or target_path); not under `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`, `C:\ProgramData\Sentinel`.
5. remove_persistence: `registry_key` is a Run/RunOnce key (HKCU or HKLM `...\Software\Microsoft\Windows\CurrentVersion\Run` or `RunOnce`) and appears in a `registry_set` event of the incident.

The investigator's validator enforces 1–5 before saving; the server re-checks on approve; the agent re-checks before executing. **Three independent checks.**

## 6.7 Database (SQLite, owned by Person 3)

| Table | Key columns (JSON columns stored as TEXT) |
|---|---|
| `hosts` | host_id PK, hostname UNIQUE, label, os_version, ip, agent_version, first_seen, last_seen |
| `events` | event_id PK, host_id, ts, source, source_event_id, record_id, event_type, process_guid, pid, image, command_line, user, parent_process_guid, parent_image, target_path, dst_ip, dst_port, dst_hostname, dns_query, sha256, tags JSON, raw JSON, full JSON. UNIQUE(host_id, source, record_id). INDEX(host_id, ts), INDEX(process_guid), INDEX(parent_process_guid) |
| `alerts` | alert_id PK, host_id, incident_id, rule_id, severity, ts, title, description, mitre JSON, trigger_event_ids JSON, process_guid |
| `incidents` | incident_id PK, number UNIQUE, host_id, title, severity, status, verdict, confidence, summary, primary_process_guid, alert_count, first_seen, last_seen, created_at, updated_at, report_id |
| `investigation_steps` | step_id PK, incident_id, seq, ts, kind, title, content, data JSON. UNIQUE(incident_id, seq) |
| `reports` | report_id PK, incident_id, created_at, full JSON |
| `actions` | action_id PK, incident_id, host_id, action_type, target JSON, reason, risk, reversible, evidence_event_ids JSON, status, created_at, decided_at, decided_by, executed_at, result_message, undo_data JSON |
| `commands` | command_id PK, host_id, action_id, kind, action_type, target JSON, undo_data JSON, created_at, expires_at, status |
| `feedback` | feedback_id PK, incident_id, kind, allow_kind, allow_value, note, created_at |
| `lab_runs` | run_id PK, started_at, results JSON |

## 6.8 Fixture: `fixtures/scenario_invoice.json`

Shape: `{"host": Host, "events": [NormalizedEvent], "alerts": [Alert]}`. Person 3 writes it in the first 45 minutes from this table so Persons 2 and 4 can work offline. Base time T = `2026-12-13T10:00:00.000Z`. Host label `Sara-Finance-PC`, user `FINCORP\sara`.

| # | ts | type | process (guid) | details | tags |
|---|---|---|---|---|---|
| e01 | T+0s | process_start | `explorer.exe` (pg-EXP) → `C:\Users\sara\Downloads\Invoice_2026_0412.pdf.exe` (pg-INV) | parent explorer | R-007 |
| e02 | T+1s | file_create | pg-INV | `C:\Users\sara\AppData\Local\Temp\inv_helper.ps1` | |
| e03 | T+2s | process_start | pg-INV → `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` (pg-PS) | cmd `powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\Users\sara\AppData\Local\Temp\inv_helper.ps1` | R-001, R-002 |
| e04 | T+4s | file_access | pg-PS | `C:\SentinelLab\canary\passwords.txt` | R-003 |
| e05 | T+4s | file_access | pg-PS | `C:\SentinelLab\canary\aws_credentials.txt` | R-003 |
| e06 | T+6s | network_connect | pg-PS | dst `192.168.43.50:9000` tcp | R-004 |
| e07 | T+16s | network_connect | pg-PS | dst `192.168.43.50:9000` tcp (repeat beacon) | R-004 |
| e08 | T−120s | process_start | explorer → `C:\Program Files\Google\Chrome\Application\chrome.exe` (pg-CHR) | benign noise | |
| e09 | T−100s | network_connect | pg-CHR | dst `142.250.181.14:443` | |
| e10 | T−90s | process_start | explorer → `C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE` (pg-XLS) | benign noise | |

Alerts: R-007 (e01, medium), R-001 (e03, high), R-002 (e03, medium), R-003 (e04+e05, critical), R-004 (e06, high). Use real-looking GUIDs like `{5a1b2c3d-1111-6789-0000-000000000001}`.

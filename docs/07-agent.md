# 7. Person 1: Endpoint Agent (`/agent`)

**Goal:** a Python program running as Administrator on Laptop A that reads real Windows telemetry, normalizes it, detects suspicious behaviour with 7 rules, ships events and alerts to the server, and safely executes approved response actions (with undo).

## 7.1 Prerequisites (check, install if missing)

Base tools (5.2), Python venv (5.3, agent row), Sysmon (5.4), audit policy (5.5). Run the agent terminal **as Administrator** (needed for the Security log, firewall and killing processes).

## 7.2 Module layout

```
agent/sentinel_agent/
  __main__.py      entry: python -m sentinel_agent
  config.py        reads .env (SENTINEL_SERVER_URL, token, label, lab root, intervals, DRY_RUN)
  state.py         C:\ProgramData\Sentinel\agent-state.json: host_id, last record_id per channel
  api_client.py    httpx client: register, heartbeat, send events/alerts, poll commands, post results, allowlist
  collector.py     reads Sysmon + Security channels from last record_id (pywin32 EvtQuery/EvtNext/EvtRender)
  normalizer.py    XML → NormalizedEvent (field maps in 7.5)
  process_table.py in-memory pid → {process_guid, image, start_ts} from process_start events
  rules.py         R-001..R-007 + dedupe + allowlist (7.6)
  shipper.py       batching, retry, on-disk spool when server unreachable
  commands.py      command poll loop + dispatch to actions
  actions.py       kill_process, block_connection, quarantine_file, remove_persistence, and undo for each
  safety.py        protected lists and validation (6.6, 7.8)
  status.py        one-line console status every 5 s
agent/sysmon/sentinel-sysmon.xml
agent/scripts/setup-canary.ps1, install-agent.ps1
agent/tests/ (samples/ holds real Sysmon XML captured at the event)
```

Threads: (1) collector + normalizer + rules loop every `SENTINEL_POLL_INTERVAL_S`; (2) shipper every `SENTINEL_SHIP_INTERVAL_S`; (3) command long-poll loop; (4) heartbeat every 10 s + allowlist refresh every 60 s. Use `queue.Queue` between threads. Graceful Ctrl+C.

## 7.3 Sysmon configuration spec (`sentinel-sysmon.xml`)

Use the `schemaversion` printed by `Sysmon64.exe -s`. Goal: rich enough for the demo, quiet enough to be readable.

| Event | Rule |
|---|---|
| ProcessCreate (1) | log **all** (exclude nothing) |
| ProcessTerminate (5) | log all |
| NetworkConnect (3) | include when Image ends with `powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `python.exe`; or Image contains `\Downloads\`, `\AppData\Local\Temp\`, `\Desktop\`, `\SentinelLab\`; plus `chrome.exe`/`msedge.exe` (benign baseline) |
| FileCreate (11) | include TargetFilename beginning with `C:\SentinelLab\` or containing `\AppData\Local\Temp\`, `\Downloads\`, `\Start Menu\Programs\Startup\` |
| RegistryEvent value set (13) | include TargetObject containing `\CurrentVersion\Run` |
| DnsQuery (22) | include same Images as NetworkConnect |
| FileDeleteDetected (26) | include TargetFilename beginning with `C:\SentinelLab\` |

Apply: `Sysmon64.exe -c agent\sysmon\sentinel-sysmon.xml`. Verify with the command in 5.4.

## 7.4 Canary setup spec (`setup-canary.ps1`, Admin)

1. Create `C:\SentinelLab\canary\`, `C:\SentinelLab\documents\`, `C:\SentinelLab\quarantine-test\`.
2. Write fake-secret files into `canary\`: `passwords.txt`, `aws_credentials.txt`, `bank_portal.txt`. Every value must be obviously fake and start with `FAKE-CANARY-` (e.g. `aws_secret_access_key = FAKE-CANARY-9f2c...`).
3. Add a SACL audit rule to `canary\`: identity `Everyone`, rights `ReadData`, inheritance `ContainerInherit,ObjectInherit`, flags `Success` (PowerShell `Get-Acl -Audit` → `AddAuditRule(FileSystemAuditRule)` → `Set-Acl`).
4. Print verification instructions (5.5 step 4). The script is idempotent.

## 7.5 Collector and normalizer

**Channels:** `Microsoft-Windows-Sysmon/Operational` and `Security` (Security query filtered to `EventID=4663`). Query with XPath `*[System[EventRecordID > {last}]]` (Security: `*[System[(EventID=4663) and EventRecordID > {last}]]`), forward direction, read up to 500 per poll, render XML, parse with `xml.etree.ElementTree` (namespace `http://schemas.microsoft.com/win/2004/08/events/event`). Persist last record_id per channel in state.json after each successful normalize. On first start, begin from "now" (latest record) not from the beginning.

**Common:** `ts` from Sysmon `UtcTime` (`YYYY-MM-DD HH:MM:SS.fff`, UTC) or `System/TimeCreated/@SystemTime`; `record_id` from `System/EventRecordID`; `source_event_id` from `System/EventID`; `raw` = EventData dict (truncate values > 1,000 chars).

| Sysmon ID | event_type | Field map (EventData Name → field) |
|---|---|---|
| 1 | process_start | ProcessGuid→process_guid, ProcessId→pid, Image→image, CommandLine→command_line, User→user, IntegrityLevel→integrity_level, ParentProcessGuid/ParentProcessId/ParentImage/ParentCommandLine→parent_*, Hashes→sha256 (extract `SHA256=`) |
| 3 | network_connect | ProcessGuid, ProcessId, Image, User, Protocol→protocol, DestinationIp→dst_ip, DestinationPort→dst_port, DestinationHostname→dst_hostname (only `Initiated=true`) |
| 5 | process_end | ProcessGuid, ProcessId, Image |
| 11 | file_create | ProcessGuid, ProcessId, Image, TargetFilename→target_path |
| 13 | registry_set | ProcessGuid, ProcessId, Image, TargetObject→target_path, Details→registry_value |
| 22 | dns_query | ProcessGuid, ProcessId, Image, QueryName→dns_query, QueryResults→dns_results |
| 26 | file_delete | ProcessGuid, ProcessId, Image, TargetFilename→target_path |

| Security ID | event_type | Field map |
|---|---|---|
| 4663 | file_access | ObjectName→target_path, ProcessName→image, ProcessId (hex string like `0x1a2c`)→pid (int base 16), `SubjectDomainName\SubjectUserName`→user. `process_guid` = look up `process_table` by pid (and matching image); null if unknown. Drop events where ObjectName is a directory or the image is the agent's own python process |

`process_table`: update on every process_start; remove 60 s after process_end.

## 7.6 Detection rules

Constants: `SHELLS = {powershell.exe, pwsh.exe, cmd.exe, wscript.exe, cscript.exe, mshta.exe}`; `OFFICE = {winword.exe, excel.exe, powerpnt.exe, outlook.exe, acrord32.exe}`; `USER_WRITABLE` = path contains `\Downloads\`, `\AppData\Local\Temp\`, `\Desktop\`, `\Users\Public\`. All comparisons case-insensitive.

| ID | Name | Condition | Severity | MITRE |
|---|---|---|---|---|
| R-001 | Shell launched by document/download | process_start, image basename ∈ SHELLS, and (parent_image USER_WRITABLE or parent basename ∈ OFFICE) | high | T1059, T1204.002 |
| R-002 | Suspicious PowerShell options | process_start, image ∈ {powershell.exe, pwsh.exe}, command_line contains any of `-windowstyle hidden`, `-w hidden`, `-enc`, `-encodedcommand`, `-executionpolicy bypass`, `-ep bypass`, `downloadstring`, `iex ` | medium | T1059.001 |
| R-003 | Canary secret file accessed | file_access, target_path under `<LAB_ROOT>\canary\`, image not in {agent python, `MsMpEng.exe`, `SearchProtocolHost.exe`, `SearchIndexer.exe`} | critical | T1552.001 |
| R-004 | Shell or downloaded program contacted network | network_connect, (image ∈ SHELLS or image USER_WRITABLE), dst_ip not loopback, not SENTINEL server IP | high | T1071.001 |
| R-005 | Mass file modification | ≥ 50 file_create + file_delete events by one process_guid under `<LAB_ROOT>\documents\` or the user's Documents within 30 s | critical | T1486 |
| R-006 | Run-key persistence | registry_set, target_path contains `\CurrentVersion\Run` (incl. RunOnce) | high | T1547.001 |
| R-007 | Disguised executable run | process_start, image basename matches `\.(pdf|docx?|xlsx?|jpg|png|txt|zip)\.(exe|scr|com|bat|cmd)$` | medium | T1036.007 |

- **Dedupe:** one alert per (rule_id, process_guid) per 5 minutes; later matching events are added to the existing alert's `trigger_event_ids` only if not yet shipped.
- **Allowlist** (from server feedback): skip a rule when the event's image / dst_ip / target_path matches an allowlist value of that kind.
- Matching events get the rule ID appended to `tags`.
- Alert `title` examples: "PowerShell launched by Invoice_2026_0412.pdf.exe", "Canary file passwords.txt opened by powershell.exe".

## 7.7 Shipping

- Ship events first, then alerts (the server needs trigger events to exist).
- Batch ≤ 500 events. On network failure: append to `C:\ProgramData\Sentinel\spool.jsonl`, retry with backoff (1, 2, 4, max 10 s), drain spool first when back online.
- Register on start (retry until success); store host_id. Heartbeat every 10 s.

## 7.8 Command execution and safety

Commands are executed **one at a time in the order received**. Before every command, run `safety.check(command)`; on failure post `success=false` with the reason and do nothing.

**Protected processes (never kill):** `System`, `Registry`, `smss.exe`, `csrss.exe`, `wininit.exe`, `winlogon.exe`, `services.exe`, `lsass.exe`, `svchost.exe`, `explorer.exe`, `MsMpEng.exe`, `Sysmon64.exe`, the agent's own PID and its parent, and any image under `C:\Windows\` **except** the script hosts in SHELLS (those are allowed because attackers abuse them).

| Action | Execute | Undo |
|---|---|---|
| kill_process | Find pid; verify its executable path equals `target.image` (case-insensitive) and that `process_table[pid].process_guid == target.process_guid` when known; kill children first (recursive), then the process. Message lists killed PIDs | Not reversible → `success=false`, "kill cannot be undone" |
| block_connection | `netsh advfirewall firewall add rule name="SENTINEL-<action_id>" dir=out action=block remoteip=<ip>` + `protocol=TCP remoteport=<port>` when port set. `undo_data={"rule_name": ...}`. Note: blocks **new** connections | `netsh advfirewall firewall delete rule name="<rule_name>"` |
| quarantine_file | Refuse protected paths (6.6 rule 4). Compute SHA-256, move to `<QUARANTINE_DIR>\<action_id>\<name>.quarantined`, write `meta.json`. If locked by a running process, fail with "file in use, kill the process first" | Move back to `original_path` if free; verify hash |
| remove_persistence | Read the value (data + type) with `winreg`, store in `undo_data`, delete the value | Re-create the value with saved type and data |

`SENTINEL_DRY_RUN=true` logs what would run and returns success without doing it (use for development on non-demo laptops).

## 7.9 Milestones (build in this order)

| # | Milestone | Time | Test |
|---|---|---|---|
| M1 | config, state, api_client: register + heartbeat against server or a stub | 30 m | host appears in `GET /hosts` |
| M2 | collector for both channels with bookmarks | 60 m | prints new events live while you open apps |
| M3 | normalizer + process_table; save 5 real XML samples per event ID to `tests/samples/` | 45 m | `pytest tests/test_normalizer.py` |
| M4 | rules R-001..R-007 + dedupe + allowlist | 60 m | `pytest tests/test_rules.py` using the fixture events |
| M5 | shipper with spool | 30 m | stop server, generate events, restart server, nothing lost |
| M6 | commands, actions, safety, undo | 90 m | unit tests for safety; live test each action on a dummy target (notepad.exe, dummy file, dummy Run value named `SentinelTest`) |
| M7 | sysmon XML, setup-canary.ps1, install-agent.ps1, status line | 30 m | fresh laptop setup in < 10 minutes |

## 7.10 Done checklist

- [ ] Agent registers, heartbeats; host shows online in dashboard.
- [ ] Opening Notepad produces a process_start event on the server within 3 s.
- [ ] Opening a canary file produces R-003 within 3 s.
- [ ] All 3 lab scenarios (section 11) produce the expected alerts.
- [ ] Each of the 4 actions executes and undoes correctly on dummy targets; protected-process kill is refused.
- [ ] Server outage for 60 s loses no events.
- [ ] `ruff check` clean; `pytest` green. STATUS.md updated.

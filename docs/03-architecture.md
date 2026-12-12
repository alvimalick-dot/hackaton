# 3. System architecture

## 3.1 Big picture

```
 ┌──────────────── DEMO LAPTOP  ("Sara's work PC")  ── Laptop A ────────────────┐
 │                                                                              │
 │  Windows event logs                    SENTINEL ENDPOINT AGENT (Python)      │
 │  ┌──────────────────────┐   poll 1s   ┌──────────────────────────────────┐   │
 │  │ Sysmon/Operational   │ ──────────▶ │ Collector → Normalizer           │   │
 │  │ Security (4663)      │             │        │                         │   │
 │  └──────────────────────┘             │        ▼                         │   │
 │                                       │ Rule engine (7 rules) ──alerts──┐│   │
 │  Lab simulations (section 11)         │        │ events                 ││   │
 │  C:\SentinelLab\...                   │        ▼                        ││   │
 │                                       │ Shipper (batch every 2s) ───────┼┼──────┐
 │                                       │                                 ││   │  │
 │                                       │ Command runner ◀── poll 2s ─────┼┼──┐ │  │
 │                                       │  kill / block / quarantine /    ││  │ │  │
 │                                       │  remove persistence / undo      ││  │ │  │
 │                                       └──────────────────────────────────┘   │  │
 └──────────────────────────────────────────────────────────────────────────┼──┼──┘
                                                                            │  │ HTTPS/HTTP + token
 ┌──────────────── SENTINEL SERVER  ── Laptop B ────────────────────────────┼──┼──┐
 │  FastAPI  (port 8000)                                                    ▼  ▼  │
 │  ┌──────────────┐  ┌──────────────────┐  ┌──────────────────────────────────┐ │
 │  │ Agent API    │  │ Incident manager │  │ AI INVESTIGATOR (Python package) │ │
 │  │ events/alerts│─▶│ group alerts →   │─▶│ LLM tool loop → validator →      │ │
 │  │ commands     │  │ incidents        │  │ verifier → report + actions      │ │
 │  └──────────────┘  └──────────────────┘  └───────────────┬──────────────────┘ │
 │  ┌──────────────┐  ┌──────────────────┐                  │ Anthropic API      │
 │  │ SQLite (WAL) │  │ Graph + timeline │                  ▼ (internet)         │
 │  └──────────────┘  │ builder (NetworkX)│                                       │
 │  ┌──────────────┐  └──────────────────┘                                       │
 │  │ WebSocket hub│ ─── live updates ──▶  DASHBOARD (Next.js, port 3000)         │
 │  └──────────────┘                       used by the IT admin                   │
 └────────────────────────────────────────────────────────────────────────────────┘

 ┌──── "ATTACKER" SIM RECEIVER ── Laptop C (any teammate) ── port 9000 ────┐
 │ Tiny HTTP server that logs beacons from simulations. Proves blocking.  │
 └────────────────────────────────────────────────────────────────────────┘
```

**No virtual machine is required.** Laptop A is a normal teammate laptop used as the "victim". Simulations are harmless by design (section 11).

## 3.2 Components and owners

| Component | Folder | Owner | Language | Runs on |
|---|---|---|---|---|
| Shared contract models | `shared/` | Person 3 (first 45 min) | Python (Pydantic v2) | imported by agent, server, investigator |
| Fixtures (sample incident data) | `fixtures/` | Person 3 (first 45 min) | JSON | used by everyone offline |
| Endpoint Agent | `agent/` | Person 1 | Python 3.12 | Laptop A, as Administrator |
| AI Investigator | `investigator/` | Person 2 | Python 3.12 | inside the server process |
| Backend server | `server/` | Person 3 | Python 3.12 FastAPI | Laptop B |
| Dashboard | `dashboard/` | Person 4 | TypeScript, Next.js | Laptop B (browser anywhere) |
| Lab (simulations, receiver, benchmark) | `lab/` | Integrator (+ Person 1 help) | Python, PowerShell | Laptop A (sims), Laptop C (receiver) |

## 3.3 End-to-end flow (the demo path)

```
 1  Sim "invoice" runs on Laptop A ─▶ hidden PowerShell ─▶ opens canary file ─▶ connects to Laptop C:9000
 2  Windows writes Sysmon 1, 1, 3 and Security 4663 events
 3  Agent collector reads them (≤1 s), normalizer converts to NormalizedEvent
 4  Rule engine fires R-001 (shell from Downloads), R-002 (hidden PS), R-003 (canary), R-004 (outbound shell)
 5  Shipper sends events batch + alerts to server  (POST /events/batch, POST /alerts)
 6  Incident manager: first alert opens Incident INC-0001 (status=new), later alerts join it (same host, 10-min window)
 7  Incident manager starts the Investigator (status=investigating); each step is saved + pushed over WebSocket
 8  Investigator: plan → tools (process tree, activity, baseline, IP check) → hypothesis → report draft
 9  Validator: every cited event ID exists and belongs to this incident; every action is on the allowlist and targets
    an entity seen in the evidence. Invalid items are removed and logged as a "validation" step.
10  Verifier (second LLM call): tries to disprove the conclusion; adjusts confidence; lists missing evidence
11  Report saved; proposed actions saved (status=proposed); incident status=awaiting_approval
12  Dashboard shows everything live; admin clicks APPROVE on "Kill process" and "Block connection"
13  Server creates Commands for host; agent's command poll picks them up (≤2 s)
14  Agent safety-checks and executes; posts result; action status=succeeded; incident status=contained
15  Receiver on Laptop C shows no further beacons. Admin clicks "Mark resolved". Report exportable.
```

Target latency from step 1 to report ready: **under 60 seconds** (rules < 3 s, investigation 20–45 s).

## 3.4 Why this design is reliable

| Risk | Design answer |
|---|---|
| LLM hallucinates | LLM never sees raw firehose; it requests evidence via tools; every claim must cite event IDs; server validates citations |
| LLM is prompt-injected by attacker-controlled text (command lines, file names) | Tool results are marked as untrusted data in the system prompt; LLM cannot execute anything, only *propose* from a fixed allowlist; human approves; code validates targets |
| LLM API down / refuses / no key | **Rules-only mode**: deterministic report generated from alerts and the process tree (section 8.8) |
| Agent kills the wrong process | Command carries expected image path + ProcessGuid; agent re-checks before acting; protected-process list |
| Blocking cuts the agent off from the server | Block refuses the server's IP unless port-scoped and not the server port |
| False alarm | Verifier pass + admin "false positive" feedback creates an allowlist entry used by rules and the investigator |
| Demo network fails | Single-laptop fallback mode (section 13.7) and a recorded backup video |

## 3.5 Network and ports

| Service | Host | Port | Notes |
|---|---|---|---|
| SENTINEL server (FastAPI) | Laptop B | 8000 | Bind `0.0.0.0`; open Windows Firewall inbound 8000 on Laptop B |
| Dashboard (Next.js) | Laptop B | 3000 | Talks to server via `NEXT_PUBLIC_API_URL` |
| WebSocket | Laptop B | 8000 `/ws` | Same FastAPI app |
| Sim receiver | Laptop C | 9000 | Open inbound 9000 on Laptop C |

All three laptops must be on the **same network**. Hackathon Wi-Fi often blocks device-to-device traffic: bring a **phone hotspot** as the demo network.

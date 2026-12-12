# SENTINEL AI

**An AI security analyst for small companies that have no security team.**

A Windows agent watches what really happens on each PC. Detection rules raise alerts, and an
AI investigator works through the evidence step by step, the way a human analyst would. The IT
admin gets a plain-English report with every claim linked to the raw Windows event behind it,
plus one-click response actions that can be undone. Nothing runs without a human's approval.

> **Rules detect · AI investigates · code verifies · humans approve**

![Incident report](docs/screenshots/ai-report.png)

---

## The problem

Most small businesses have one overworked IT person and no security team. Security tools bury
them in alerts they can't interpret: *"powershell.exe spawned by Invoice_2026_0412.pdf.exe"*.
Is that an attack? What did it touch? What should they do now? Hiring an analyst or paying for
a managed security service is out of reach, so alerts get ignored until it's too late.

## What SENTINEL AI does

1. **Collects real telemetry.** The agent reads Sysmon and Windows Security events (file
   access, process starts, network connections, registry changes) and normalises them.
2. **Detects.** Seven detection rules (R-001 to R-007), mapped to MITRE ATT&CK, raise alerts.
   They cover shells launched from downloads, hidden PowerShell, canary secret-file access, shells
   calling out to the network, mass file changes (ransomware), Run-key persistence and disguised
   `.pdf.exe` files.
3. **Groups alerts into incidents.** Related alerts on one host become one incident with a severity.
4. **Investigates.** The AI investigator calls tools such as process tree, process activity,
   baseline, IP check, file check and event search, forms hypotheses, and writes a report.
   You watch every step live.
5. **Verifies.** Code checks every evidence ID the AI cites against the database and rejects any
   unsafe action (for example, killing system processes or blocking the server). A second AI
   pass then challenges the report and can lower its confidence.
6. **Responds, with your approval.** The admin approves or rejects each proposed action: kill
   a process, block a connection, quarantine a file, remove persistence. The agent runs the
   approved actions, and reversible ones can be undone in one click.

## Screenshots

| Live AI investigation | Attack graph |
|---|---|
| ![AI investigation](docs/screenshots/ai-investigation.png) | ![Attack graph](docs/screenshots/attack-graph.png) |
| **Every claim links to the raw Windows event** | **Approve → contained → undo** |
| ![Evidence drawer](docs/screenshots/evidence-drawer.png) | ![Contained](docs/screenshots/contained.png) |

![Overview](docs/screenshots/overview.png)

## Why you can trust it

- **Evidence or nothing.** The report shows only findings whose cited event IDs exist in the
  database. Unsupported claims are dropped or downgraded to "hypothesis".
- **Safety rules in code, not in the prompt.** The investigator *and* the server re-check
  every action, so protected processes, system paths, the SENTINEL server's own IP and
  allow-listed items can never be targeted.
- **Human in the loop.** Every action needs an explicit Approve and Confirm. Firewall
  blocks, quarantines and registry removals can be undone.
- **Prompt-injection aware.** Event data is wrapped as `<evidence untrusted="true">`, so text
  inside logs is treated as data, never as instructions.
- **Never stuck.** If the AI is unavailable, slow or declines, SENTINEL produces a deterministic
  rules-only report automatically. The dashboard can switch between both modes live.
- **Secure by default.** Agent endpoints need a token (constant-time compare), there is no
  `shell=True` and no `dangerouslySetInnerHTML`, and secrets stay only in `.env`.

## Architecture

```
 Windows PC (agent)                  Server (FastAPI + SQLite)                Dashboard (Next.js)
┌───────────────────────┐  HTTP    ┌──────────────────────────────┐   WS    ┌────────────────────┐
│ Sysmon + 4663 events  │ ───────▶ │ ingest → rules alerts →      │ ──────▶ │ live incidents,    │
│ normalise · R-001..7  │  alerts  │ incidents → investigator     │  REST   │ investigation feed,│
│ execute approved      │ ◀─────── │ (AI tool loop + validator +  │ ◀────── │ attack graph,      │
│ actions (+ undo)      │ commands │  verifier) → actions queue   │ approve │ approve / undo     │
└───────────────────────┘          └──────────────────────────────┘         └────────────────────┘
```

| Part | Folder | Stack |
|---|---|---|
| Endpoint agent | `agent/` | Python 3.12, Sysmon, Windows Event Log, `netsh` firewall |
| Shared contracts | `shared/` | Pydantic v2 models (the API contract) |
| Server | `server/` | FastAPI, SQLAlchemy/SQLite (WAL), NetworkX, WebSockets |
| AI investigator | `investigator/` | Tool-using agent loop; Anthropic Claude, AWS Bedrock or Paranine (OpenAI-compatible) |
| Dashboard | `dashboard/` | Next.js 16, React 19, Tailwind 4, React Flow + dagre |
| Demo tools | `lab/`, `fixtures/` | Recorded attack scenario + response simulator |

## Quick start (Windows, PowerShell)

Prerequisites: Python 3.12 and Node.js 20+.

```powershell
# 1. Python packages
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e shared -e server -e investigator

# 2. Config: copy the example, then set SENTINEL_ENV=dev and a long random SENTINEL_AGENT_TOKEN.
#    For AI mode, set LLM_PROVIDER and the matching key (see "AI providers" below).
Copy-Item .env.example .env

# 3. Server (terminal 1)
python -m uvicorn sentinel_server.main:app --host 0.0.0.0 --port 8000

# 4. Response simulator for demos without the Windows agent (terminal 2)
python lab\demo_agent.py

# 5. Dashboard (terminal 3)
cd dashboard; npm install; npm run build; npm run start
```

Open **http://localhost:3000**.

To protect a real PC instead: install Sysmon, run `agent\scripts\install-agent.ps1` as
Administrator (it applies the SENTINEL Sysmon config), then run `python -m sentinel_agent`
in an Administrator terminal. See `docs/07-agent.md`.

## Demo in 3 minutes

1. **Simulate attack** (red button). This replays a realistic attack: a fake invoice
   `Invoice_2026_0412.pdf.exe` launches hidden PowerShell, reads canary password and AWS
   credential files, and beacons to 192.168.43.50:9000. A critical incident appears instantly.
2. **Watch the investigation.** In *AI investigator* mode the feed shows each tool call,
   hypothesis and validation live. In *Rules-only* mode the report is ready in seconds.
3. **Check the evidence.** Open the Timeline, Attack graph and Report tabs, and click any event
   ID to see the raw Windows event.
4. **Respond.** Approve the proposed actions and the incident becomes **contained**. Undo
   the firewall block to show the actions can be reversed.

The **Rules-only | AI investigator** switch in the top bar shows both modes side by side.

## AI providers

| `LLM_PROVIDER` | Needs | Notes |
|---|---|---|
| `anthropic` | `ANTHROPIC_API_KEY` | Claude; refusal fallback built in |
| `bedrock` | AWS credentials, `AWS_REGION` | Claude on AWS Bedrock |
| `paranine` | `PARANINE_API_KEY` | OpenAI-compatible gateway; tested with `paranine/qwen4-35b-a3b`, about 2 min per investigation |
| `none` | nothing | Deterministic rules-only reports |

If the key is missing or the provider fails, SENTINEL falls back to rules-only automatically.

## Tests

```powershell
cd shared; pytest -q        # contract models
cd server; pytest -q        # API, grouping, graph, actions, live updates, validation
cd investigator; pytest -q  # tool loop, validator, fallback (live AI test skipped without a key)
cd agent; pytest -q         # normaliser, rules, safety, actions, shipping
cd dashboard; npm run lint; npm run build
```

The full flow (simulate → AI investigation → report → approve → contained → undo) has been
run end to end, both through the API and by a scripted click-through in Microsoft Edge.

## Honest limitations

- The agent passes its unit and HTTP tests but has not yet been run against live Sysmon on a
  real PC. The demo uses a recorded attack plus `lab/demo_agent.py`, which **simulates**
  response actions and changes nothing on the machine.
- An AI investigation with open models takes about 2 minutes. The second-opinion verifier
  sometimes returns unusable output and is then shown as "Verifier unavailable".
- The `/api/v1/dev/*` endpoints (demo loader and AI switch) exist only when `SENTINEL_ENV=dev`.

## Docs

- Product and architecture: `docs/01-product.md`, `docs/03-architecture.md`
- API contract: `docs/06-contracts.md`
- Per-component specs: `docs/07-agent.md` … `docs/11-lab.md`
- Security design: `docs/12-security-of-sentinel.md`
- Pitch notes: `docs/15-pitch.md`
- Full blueprint: `SENTINEL-AI-Blueprint.pdf`

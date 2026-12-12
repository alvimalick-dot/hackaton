# 5. Environment setup and auto-install

**Instruction to every AI assistant:** before building, run the checks for your role. If a check fails, install with the given command, open a **new** PowerShell window (so PATH refreshes), and re-check. Only start building when all checks for your role pass. Report what you installed.

All commands are **PowerShell on Windows 11**. Use `python`/`py`, not `python3`. Commands marked **(Admin)** need "Run as Administrator".

## 5.1 Pre-event checklist (do this the night before; no product code)

- [ ] Everyone: Git, Python 3.12, Node.js LTS, VS Code/Kiro installed and verified (5.2).
- [ ] Everyone: can clone the team repo and push to their own branch.
- [ ] Laptop A (demo laptop): Sysmon installed with a default config and events visible (5.4). Audit policy enabled (5.5).
- [ ] Laptop B: firewall inbound rule for 8000 and 3000. Laptop C: inbound 9000 (5.6).
- [ ] Anthropic API key obtained and tested by the integrator (5.7). Check if the hackathon gives credits (AWS / Paranine).
- [ ] Phone hotspot tested: all three laptops can ping each other.
- [ ] `anthropics/skills` cloned and `spec-kit` installed (5.9).
- [ ] Repo skeleton pushed: `AGENTS.md`, `CLAUDE.md`, `.kiro/steering/`, `skills/`, `docs/`, `STATUS.md`, `.env.example`, `.gitignore` (no code).

## 5.2 Base tools (all roles)

| Tool | Check | Install if missing |
|---|---|---|
| winget | `winget --version` | Install "App Installer" from Microsoft Store |
| Git | `git --version` | `winget install -e --id Git.Git` |
| Python 3.12 | `py -3.12 --version` | `winget install -e --id Python.Python.3.12` |
| Node.js LTS (≥ 20) | `node --version` and `npm --version` | `winget install -e --id OpenJS.NodeJS.LTS` |
| uv (needed for spec-kit) | `uv --version` | `winget install -e --id astral-sh.uv` |
| GitHub CLI (optional) | `gh --version` | `winget install -e --id GitHub.cli` |

Then once per user: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` (allows local `.ps1` scripts and venv activation).

## 5.3 Python environment (Persons 1, 2, 3, integrator)

```powershell
cd sentinel-ai
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

Per role (run after the folders exist):

| Role | Install |
|---|---|
| Person 1 (agent, Laptop A) | `pip install -e shared -e agent` ; agent deps: `pywin32 psutil httpx pydantic pytest ruff` |
| Person 2 (investigator) | `pip install -e shared -e investigator` ; deps: `anthropic pydantic pytest ruff` |
| Person 3 (server, Laptop B) | `pip install -e shared -e investigator -e server` ; deps: `fastapi "uvicorn[standard]" sqlalchemy networkx httpx pydantic pydantic-settings python-dotenv pytest pytest-asyncio ruff` |
| Integrator | all of the above + `pyinstaller` (lab) |

Verify: `python -c "import fastapi, sqlalchemy, networkx, anthropic; print('ok')"` (server) or `python -c "import win32evtlog, psutil, httpx; print('ok')"` (agent).

If `pywin32` import fails after install, run `python .venv\Scripts\pywin32_postinstall.py -install` (Admin).

## 5.4 Sysmon (Laptop A only, Admin)

1. Download `https://download.sysinternals.com/files/Sysmon.zip`, extract to `C:\Tools\Sysmon`.
2. Before the event, test with no config: `C:\Tools\Sysmon\Sysmon64.exe -accepteula -i`.
3. At the event, Person 1 writes `agent/sysmon/sentinel-sysmon.xml` (spec in 7.3) and applies it: `C:\Tools\Sysmon\Sysmon64.exe -c agent\sysmon\sentinel-sysmon.xml`.
4. Verify: `Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 | Format-List Id,TimeCreated,Message`.
5. Uninstall after the hackathon if wanted: `Sysmon64.exe -u`.

## 5.5 File access auditing for canary files (Laptop A only, Admin)

1. Enable the audit subcategory: `auditpol /set /subcategory:"File System" /success:enable`.
2. Verify: `auditpol /get /subcategory:"File System"` shows "Success".
3. At the event, Person 1's `agent/scripts/setup-canary.ps1` creates `C:\SentinelLab\canary\` with fake-secret files and adds a **SACL** audit rule (Everyone, ReadData, Success, inherited). Spec in 7.4.
4. Verify by opening a canary file in Notepad, then: `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4663} -MaxEvents 3`.

## 5.6 Firewall openings

```powershell
# Laptop B (Admin)
New-NetFirewallRule -DisplayName "SENTINEL server 8000" -Direction Inbound -Protocol TCP -LocalPort 8000 -Action Allow
New-NetFirewallRule -DisplayName "SENTINEL dashboard 3000" -Direction Inbound -Protocol TCP -LocalPort 3000 -Action Allow
# Laptop C (Admin)
New-NetFirewallRule -DisplayName "SENTINEL sim receiver 9000" -Direction Inbound -Protocol TCP -LocalPort 9000 -Action Allow
```

Set the hotspot network profile to **Private** on all laptops (Settings → Network → Properties).

## 5.7 AI provider key

- Create an API key in the Anthropic Console (console.anthropic.com) and put it **only** in `sentinel-ai/.env` on Laptop B as `ANTHROPIC_API_KEY=...`. Never commit it. Never paste it into chat with an AI.
- Test (integrator): `python -c "import anthropic; c=anthropic.Anthropic(); print(c.models.retrieve('claude-opus-5-5').id)"`.
- No key or no internet? The server runs in **rules-only mode** automatically (8.8). The demo still works, just without AI narrative.
- Optional: AWS Bedrock. Set `LLM_PROVIDER=bedrock` and AWS credentials; the investigator's `llm.py` switches client (8.10).

## 5.8 `.env.example` (integrator creates; every key documented)

```
# --- Server (Laptop B) ---
SENTINEL_ENV=dev
SENTINEL_DB_PATH=./data/sentinel.db
SENTINEL_AGENT_TOKEN=change-me-long-random      # shared secret, agents send it in X-Sentinel-Agent-Token
SENTINEL_CORS_ORIGINS=http://localhost:3000,http://<LAPTOP_B_IP>:3000
SENTINEL_INCIDENT_WINDOW_MIN=10
SENTINEL_AUTO_INVESTIGATE=true
# --- AI ---
LLM_PROVIDER=anthropic                           # anthropic | bedrock | none
ANTHROPIC_API_KEY=
LLM_MODEL=claude-opus-5-5
LLM_EFFORT=medium                                # low | medium | high
LLM_MAX_TOOL_CALLS=15
LLM_TIMEOUT_S=120
# --- Agent (Laptop A) ---
SENTINEL_SERVER_URL=http://<LAPTOP_B_IP>:8000
SENTINEL_HOST_LABEL=Sara-Finance-PC
SENTINEL_LAB_ROOT=C:\SentinelLab
SENTINEL_QUARANTINE_DIR=C:\ProgramData\Sentinel\quarantine
SENTINEL_POLL_INTERVAL_S=1
SENTINEL_SHIP_INTERVAL_S=2
# --- Dashboard ---
NEXT_PUBLIC_API_URL=http://<LAPTOP_B_IP>:8000
NEXT_PUBLIC_WS_URL=ws://<LAPTOP_B_IP>:8000/ws
NEXT_PUBLIC_MOCK=false
# --- Lab ---
SIM_RECEIVER_URL=http://<LAPTOP_C_IP>:9000/beacon
```

## 5.9 AI-assistant helpers: `anthropics/skills` and `github/spec-kit`

These help the AIs work in a disciplined way. They are **tools for the team, not product code**, so they can be installed before the event.

### anthropics/skills (reference skills, SKILL.md format)

- Clone once per laptop, **outside** the repo: `git clone https://github.com/anthropics/skills C:\Tools\anthropic-skills`.
- Claude Code users can also add it as a plugin marketplace: inside Claude Code run `/plugin marketplace add anthropics/skills` and install what you want (check the repo README for the current command).
- Use: open a skill there (e.g. `skill-creator`, `webapp-testing`, `mcp-builder`) as an example when writing or improving our own `skills/*/SKILL.md`. The dashboard owner can use `webapp-testing` to drive the UI with Playwright for checks.
- Our own project skills in `skills/` **take priority** over anything generic.

### github/spec-kit (spec-driven development)

- Install the CLI: `uv tool install specify-cli --from git+https://github.com/github/spec-kit.git` → verify `specify --help`.
- The **integrator** initialises it once in the repo before the event: `specify init --here --ai claude` (or `--ai copilot`, `--ai gemini`, `--ai cursor` depending on the tool; `specify init --help` lists the options). Commit the generated `.specify/` folder and agent command files.
- How we use it: our "spec" is this blueprint. Each person can run spec-kit's `/specify` → `/plan` → `/tasks` → `/implement` commands **pointing at their role section** to get a task list before coding. If it fights with Kiro specs, **use Kiro specs** (the partner tool) and treat spec-kit as optional.
- In Kiro: create one spec per role (`.kiro/specs/<role>/requirements.md, design.md, tasks.md`) by asking Kiro: "Create a spec from docs/07-agent.md". Show these specs to judges as evidence of spec-driven AI development.

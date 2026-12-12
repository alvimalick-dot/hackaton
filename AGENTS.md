# AGENTS.md — rules for every AI assistant working on SENTINEL AI

SENTINEL AI is an endpoint investigation & response product: a Windows agent collects real telemetry (Sysmon + Security 4663), detection rules raise alerts, a FastAPI server groups them into incidents, an LLM investigator investigates with tools and evidence validation, and a Next.js dashboard lets an IT admin approve reversible response actions.

## Read before doing anything
1. `docs/00-how-to-use.md` (find your kickoff prompt)
2. `docs/01-product.md`, `docs/03-architecture.md`
3. `docs/06-contracts.md` (**the contracts are law**)
4. `docs/05-setup.md` → check and install prerequisites for your role, verify, then build
5. Your role section: agent `docs/07-agent.md`, investigator `docs/08-investigator.md`, backend `docs/09-backend.md`, dashboard `docs/10-dashboard.md`, integrator `docs/11-lab.md` + `docs/13-integration.md`
6. Project skills in `skills/` (conventions, security, testing, integration)

## Hard rules
- **Ownership:** edit only your role's folder (`agent/`, `investigator/`, `server/`, `dashboard/`, `lab/`) plus `STATUS.md`. `shared/` and `fixtures/` belong to Person 3 until H0:45, then are frozen. Root files belong to the integrator. If you need a change elsewhere, stop and tell your human.
- **Contracts:** use exactly the names, fields, enums and endpoints in `docs/06-contracts.md`. Never invent a field or endpoint. If the contract seems wrong, stop and ask.
- **Build order:** follow the milestone table in your role section, one milestone at a time; run its test before moving on.
- **Prerequisites first:** before coding, run the checks for your role in `docs/05-setup.md`; install anything missing with the given commands; re-verify in a new terminal.
- **Environment:** Windows 11, PowerShell. Use `py -3.12` / `python` (venv), never `python3`. Paths with backslashes in PowerShell. Admin terminal only where the docs say so.
- **Security:** follow `skills/sentinel-security/SKILL.md` and `docs/12-security-of-sentinel.md`. Never print, log or commit secrets. Never use `shell=True` or string-built shell commands. Never use `dangerouslySetInnerHTML`.
- **Simulations:** lab code may only touch `C:\SentinelLab\`, one helper in `%TEMP%`, HKCU Run values named `SentinelSim*`, and the team's own receiver. Never send file contents over the network.
- **No scope creep:** build what the section lists. Ideas go to `STATUS.md` under "Later".
- **Report honestly:** after each milestone say what works, what was tested, and what does not work yet.
- **Git:** small commits on your `feat/<role>` branch with messages like `agent: add sysmon collector`. Never commit `.env`, keys, `*.db`, `node_modules/`, `.venv/`.

## Commands
- Python lint/test (per package folder): `ruff check .` and `pytest -q`
- Server: `uvicorn sentinel_server.main:app --host 0.0.0.0 --port 8000`
- Agent (Admin): `python -m sentinel_agent`
- Investigator offline: `python -m sentinel_investigator --fixture fixtures/scenario_invoice.json [--no-llm]`
- Dashboard: `npm run dev`, `npm run lint`, `npm run build`

# 4. Tech stack, repository layout, ownership and git

## 4.1 Stack

| Layer | Choice | Why |
|---|---|---|
| Endpoint agent | Python 3.12, `pywin32` (event log API), `psutil`, `httpx`, `pydantic` v2 | Reads Windows event logs natively; fast to build |
| Telemetry | Sysmon (Sysinternals) + Windows Security audit (4663) | Free, real, Microsoft-supported |
| Backend | Python 3.12, FastAPI, Uvicorn, SQLAlchemy 2.0, SQLite (WAL mode), NetworkX | Same language as agent and AI; simple deploy |
| AI | Anthropic Python SDK, model `claude-opus-5-5` (configurable), adaptive thinking, tool use, structured outputs | Strong reasoning + tool use; swap via env var |
| Dashboard | Next.js (App Router) + TypeScript, Tailwind CSS, shadcn/ui, `@xyflow/react` (React Flow), `lucide-react`, `date-fns` | Fast, good-looking, graph support |
| Tests | `pytest`, `pytest-asyncio`, `httpx` test client; dashboard: type check + lint + manual checklist | Enough for a hackathon |
| Lint/format | `ruff` (Python), ESLint + Prettier (TS) | One command each |
| Dev tool | Kiro (primary, partner tool) + any CLI AI | Kiro specs = this blueprint |

## 4.2 Repository layout (monorepo)

```
sentinel-ai/
├── AGENTS.md                  ← rules for every AI (read first)
├── CLAUDE.md                  ← points to AGENTS.md
├── .kiro/steering/sentinel.md ← points to AGENTS.md (Kiro)
├── STATUS.md                  ← progress board, everyone updates
├── README.md                  ← how to run everything
├── .env.example               ← all config keys, no secrets
├── .gitignore
├── docs/                      ← this blueprint (Markdown)
├── skills/                    ← project skills (SKILL.md files)
│   ├── sentinel-conventions/SKILL.md
│   ├── sentinel-security/SKILL.md
│   ├── sentinel-testing/SKILL.md
│   └── sentinel-integration/SKILL.md
├── shared/                    ← Person 3 (H0–H0:45) contract models
│   ├── pyproject.toml          (package name: sentinel-shared)
│   └── sentinel_shared/
│       ├── __init__.py
│       ├── enums.py
│       ├── models.py
│       └── ids.py
├── fixtures/                  ← Person 3 (H0–H0:45)
│   ├── scenario_invoice.json
│   └── README.md
├── agent/                     ← Person 1
│   ├── pyproject.toml
│   ├── sentinel_agent/ (config, collector, normalizer, rules, shipper, commands, safety, main)
│   ├── sysmon/sentinel-sysmon.xml
│   ├── scripts/ (install-agent.ps1, setup-canary.ps1)
│   └── tests/
├── investigator/              ← Person 2
│   ├── pyproject.toml
│   ├── sentinel_investigator/ (api, loop, tools, prompts, validator, verifier, fallback, llm)
│   └── tests/
├── server/                    ← Person 3
│   ├── pyproject.toml
│   ├── sentinel_server/ (main, config, db, models_db, routers/, services/, ws, store_adapter)
│   └── tests/
├── dashboard/                 ← Person 4
│   └── (Next.js app)
└── lab/                       ← Integrator
    ├── scenarios/ (sim_invoice, sim_mass_files, sim_persistence, benign_activity)
    ├── receiver/
    ├── bench/
    └── reset-lab.ps1
```

Python packages are installed in **one shared virtual environment per laptop** with editable installs: `pip install -e shared -e investigator -e server` on Laptop B, `pip install -e shared -e agent` on Laptop A.

## 4.3 Ownership rules (prevents merge conflicts)

1. **You only edit your own folder** plus `STATUS.md`.
2. `shared/` and `fixtures/` are frozen after hour 0:45. Changing a contract requires: tell the integrator → integrator updates `docs/06-contracts.md` + `shared/` → everyone pulls.
3. Root files (`AGENTS.md`, `README.md`, `.env.example`, `.gitignore`) are owned by the integrator.
4. If your AI wants to edit another folder, **stop** and tell the owner instead.

## 4.4 Git workflow

| Branch | Owner | Merges into |
|---|---|---|
| `main` | Integrator only | — |
| `feat/shared` | Person 3 | `main` at H0:45 |
| `feat/agent` | Person 1 | `main` at checkpoints |
| `feat/investigator` | Person 2 | `main` at checkpoints |
| `feat/server` | Person 3 | `main` at checkpoints |
| `feat/dashboard` | Person 4 | `main` at checkpoints |
| `feat/lab` | Integrator | `main` |

- Commit small and often: `agent: add sysmon collector`, `server: incidents router`.
- Before every checkpoint: `git pull origin main`, merge `main` into your branch, run your tests, push, tell the integrator.
- Never commit `.env`, API keys, `*.db`, `node_modules/`, `.venv/`, quarantine folders.

## 4.5 Naming and style (summary; full rules in `skills/sentinel-conventions/SKILL.md`)

- Python: `snake_case`, type hints everywhere, Pydantic models for all data crossing a boundary, `ruff` clean.
- TypeScript: strict mode, `camelCase` variables, `PascalCase` components; API field names stay `snake_case` exactly as in contracts.
- Times: **UTC, ISO-8601 with `Z`** everywhere on the wire (`2026-12-13T10:15:30.123Z`).
- IDs: see section 6.1.
- Logs: Python `logging`, one logger per module, no `print` in product code.

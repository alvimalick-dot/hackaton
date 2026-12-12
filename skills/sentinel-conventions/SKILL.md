---
name: sentinel-conventions
description: Coding conventions for the SENTINEL AI repo (Python agent/server/investigator and Next.js dashboard). Use before writing or reviewing any SENTINEL code.
---

# SENTINEL conventions

## All code
- Contracts in `docs/06-contracts.md` are binding: exact field names (snake_case on the wire, also in TypeScript), enums, endpoints, error shape, pagination shape.
- Timestamps: UTC ISO-8601 with milliseconds and `Z`. IDs: `<prefix>_<uuid4hex>`.
- Small, single-purpose modules matching the layout in your role section. No new top-level folders.
- No dead code, no commented-out blocks, no TODOs without a STATUS.md entry.

## Python (3.12)
- Type hints on every function; Pydantic v2 models from `sentinel_shared` for all boundary data; no raw dicts crossing modules.
- `logging.getLogger(__name__)`; no `print` outside CLIs.
- Exceptions: catch specific types; never bare `except:`; never swallow silently — log with context.
- `ruff check .` and `ruff format .` clean.
- Config only via `config.py` (pydantic-settings / env), never hard-coded IPs, keys or paths.
- `subprocess.run([...], check=False, capture_output=True, text=True, timeout=15)` — list arguments, never `shell=True`.

## FastAPI
- Routers per resource under `routers/`; business logic in `services/`; routers stay thin.
- Response models declared on every route; 404/409/422 with the contract error shape.

## TypeScript / Next.js
- Strict mode; no `any`; types from `lib/contracts.ts`.
- Data access only through `lib/api.ts` and hooks in `lib/hooks.ts`.
- Components small and named by role (`ActionCard`, `StepCard`); Tailwind classes; shadcn/ui primitives; lucide icons.
- Severity/verdict/status colours only via the shared badge components.
- `npm run lint` and `npm run build` must pass.

# SENTINEL AI — Build Blueprint

**Autonomous Endpoint Investigation & Response for teams without a security team**

Version 1.0 · Hackathon build plan · Team of 4 + 1 integrator

---

## 0. How to use this document

This blueprint is the single source of truth for the SENTINEL build. Everything the team (and the AI coding assistants) needs is in here: the problem, the product, the architecture, the shared contracts, the work for each person, the test plan and the demo.

**Rule of the hackathon:** all product code is written during the event. This document contains *designs, contracts, schemas and checklists*, not code. The AIs write the code from it.

### 0.1 For humans

1. Read sections 1–3 tonight (problem, product, architecture). 20 minutes.
2. Read section 4–6 (stack, setup, contracts). Everyone must know the contracts.
3. Read your own role section (7, 8, 9 or 10). The integrator reads 11–14.
4. Before the event: finish the **pre-event checklist** in section 5.1 on your own laptop.

### 0.2 For AI coding assistants (Kiro, Claude Code, Cursor, Codex, Gemini)

Every AI must follow this order **before writing any code**:

1. Read `AGENTS.md` in the repo root (rules for all AIs).
2. Read `docs/01-product.md`, `docs/03-architecture.md`, `docs/06-contracts.md` fully.
3. Read `docs/05-setup.md` and **check every prerequisite for your role. Install anything missing** with the given `winget` / `pip` / `npm` commands, then run the verify commands. Do not start building until verification passes.
4. Read your role section only (`docs/07-...` to `docs/11-...`). Build exactly what it lists, in the order it lists, inside your own folder only.
5. Run the tests and the "Done checklist" at the end of your section. Update `STATUS.md`.

### 0.3 Kickoff prompts (copy-paste into your AI at hour 0)

**Person 1 — Endpoint Agent**
> Read AGENTS.md, then docs/01-product.md, docs/03-architecture.md, docs/05-setup.md, docs/06-contracts.md and docs/07-agent.md. First run the "Person 1" prerequisite checks in docs/05-setup.md and install anything missing. Then build the endpoint agent in /agent exactly as docs/07-agent.md specifies, milestone by milestone. Use only the contracts in docs/06-contracts.md. Do not edit files outside /agent except STATUS.md. After each milestone, run its tests and tell me what works.

**Person 2 — AI Investigator**
> Read AGENTS.md, then docs/01-product.md, docs/03-architecture.md, docs/05-setup.md, docs/06-contracts.md and docs/08-investigator.md. Run the "Person 2" prerequisite checks and install anything missing. Build the investigator package in /investigator exactly as docs/08-investigator.md specifies. Develop against the fixture in /fixtures first; do not wait for the server. Do not edit files outside /investigator except STATUS.md.

**Person 3 — Backend**
> Read AGENTS.md, then docs/01-product.md, docs/03-architecture.md, docs/05-setup.md, docs/06-contracts.md and docs/09-backend.md. Run the "Person 3" prerequisite checks and install anything missing. FIRST build /shared (the contract models) and /fixtures within 45 minutes and tell me so I can push them; the rest of the team depends on it. Then build /server as docs/09-backend.md specifies.

**Person 4 — Dashboard**
> Read AGENTS.md, then docs/01-product.md, docs/03-architecture.md, docs/05-setup.md, docs/06-contracts.md and docs/10-dashboard.md. Run the "Person 4" prerequisite checks and install anything missing. Build the dashboard in /dashboard exactly as docs/10-dashboard.md specifies. Start in MOCK mode using the fixture data; switch to the live API when the backend is ready. Do not edit files outside /dashboard except STATUS.md.

**Integrator**
> Read AGENTS.md and every file in docs/. You are the integrator. Follow docs/11-lab.md, docs/13-integration.md and docs/14-timeline.md. Check prerequisites for ALL roles on the integration machine and install anything missing. Then run the integration checkpoints in order and report pass/fail for every item in the acceptance matrix.

### 0.4 Document map

| File | Section | Who must read |
|---|---|---|
| `00-how-to-use.md` | 0. How to use, kickoff prompts | Everyone |
| `01-product.md` | 1. Problem, customer, product, pitch, rubric | Everyone |
| `02-security-primer.md` | 2. Security primer (how attacks really look) | Everyone |
| `03-architecture.md` | 3. System architecture and data flow | Everyone |
| `04-stack-and-repo.md` | 4. Tech stack, repo layout, ownership, git | Everyone |
| `05-setup.md` | 5. Environment setup and auto-install | Everyone |
| `06-contracts.md` | 6. Shared contracts (data, API, DB, WebSocket) | Everyone |
| `07-agent.md` | 7. Person 1: Endpoint Agent | Person 1 |
| `08-investigator.md` | 8. Person 2: AI Investigator | Person 2 |
| `09-backend.md` | 9. Person 3: Backend | Person 3 |
| `10-dashboard.md` | 10. Person 4: Dashboard | Person 4 |
| `11-lab.md` | 11. Attack-simulation lab and benchmark | Integrator, Person 1 |
| `12-security-of-sentinel.md` | 12. Securing SENTINEL itself | Everyone |
| `13-integration.md` | 13. Integration master plan and acceptance tests | Integrator |
| `14-timeline.md` | 14. Hour-by-hour plan, progress tracking, cut list | Everyone |
| `15-pitch.md` | 15. Pitch, demo script, judge Q&A | Everyone |
| `16-glossary.md` | 16. Glossary | Anyone new to security |

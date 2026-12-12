# 13. Integration master plan (Integrator)

The integrator owns `main`, merges everyone's work, runs the end-to-end tests, and decides what is cut. The integrator does not build a component; they keep the whole system working.

## 13.1 Integrator machine setup

The integrator machine can act as Laptop B. Install **all** roles' prerequisites (5.2–5.3, Node, all Python packages). Keep `main` cloned in its own folder; never develop there.

## 13.2 Merge order and checkpoints

| Checkpoint | When | Merge | Must pass |
|---|---|---|---|
| C0 Contracts | H0:45 | `feat/shared` (shared + fixtures) | `python -c "import sentinel_shared"`; fixture validates |
| C1 Skeleton alive | H4 | server, agent (M1–M2), dashboard (mock) | agent registers; events visible in DB; dashboard runs in mock mode |
| C2 Brain online | H8 | investigator (M1–M5), server (M5) | fixture load → AI report with valid citations streamed over WS |
| C3 Full loop | H12 | all | **live S1**: alert → incident → AI report → approve → command executed → receiver stops → undo works |
| C4 Feature complete | H16 | all | S1–S3 + benign set pass; dashboard live on all pages; benchmark runs once |
| C5 Freeze | H20 | bug fixes only | full acceptance matrix green; demo rehearsed twice |

At each checkpoint: (1) everyone pushes; (2) integrator merges in order **shared → server → investigator → agent → dashboard → lab**, resolving conflicts (there should be none outside root files); (3) run the checkpoint test; (4) post the result in `STATUS.md`; (5) assign fixes.

## 13.3 Contract-mismatch procedure

If two parts disagree on a field or endpoint: **section 6 wins**. The side that deviates fixes it. If section 6 is wrong or incomplete, the integrator edits section 6 and `shared/` together, announces it, and everyone pulls.

## 13.4 End-to-end test script (run at C3, C4, C5)

1. Start receiver on Laptop C; start server (Laptop B) with real `.env`; start dashboard; start agent on Laptop A (Admin). Run `reset-lab.ps1`.
2. Health: `GET /api/v1/health` → ok, llm_available true. Dashboard TopBar green, host online.
3. Run S1. Within 5 s: incident appears (toast). Within 60 s: report ready.
4. Check report: verdict malicious ≥ 0.8; every finding has evidence links that open real events; verification panel present; validation notes show 0 removed (or explained).
5. Approve kill_process and block_connection. Within 5 s both `succeeded`. Receiver beacons stop. Incident → contained.
6. Undo block_connection → `undone`; firewall rule gone (`netsh advfirewall firewall show rule name=all | findstr SENTINEL`).
7. Approve quarantine_file → file moved; undo → restored.
8. Run S2 and S3 with reset in between; check expected alerts/verdicts/actions (11.2).
9. Run B1–B5; check no false positives (11.2 table).
10. Stop the server for 30 s during activity; restart; no events lost (spool).
11. Set `LLM_PROVIDER=none`, run S1: rules-only report appears; demo still works.
12. Run `run_bench.py --rounds 1`; Lab page shows results.

## 13.5 Acceptance matrix ("what is built and what is not")

Fill in at C4 and C5: ✅ works · ⚠️ partial · ❌ missing.

| # | Capability | Owner | C4 | C5 |
|---|---|---|---|---|
| A1 | Agent registers, heartbeats, host online/offline | P1/P3 | | |
| A2 | Sysmon + 4663 events collected and normalized | P1 | | |
| A3 | Rules R-001..R-007 fire on S1–S3 | P1 | | |
| A4 | Spool survives server outage | P1 | | |
| A5 | 4 actions + undo, safety refusals | P1 | | |
| B1 | Event ingest with dedupe | P3 | | |
| B2 | Incident grouping + status machine | P3 | | |
| B3 | Graph + timeline endpoints | P3 | | |
| B4 | Investigation runner + WS streaming | P3 | | |
| B5 | Approve/reject/undo + command lifecycle + expiry | P3 | | |
| C1 | AI loop with tools, budget, timeout | P2 | | |
| C2 | Validator removes bad citations/actions | P2 | | |
| C3 | Verifier adjusts confidence | P2 | | |
| C4 | Rules-only fallback | P2 | | |
| C5 | Prompt-injection test passes | P2 | | |
| D1 | Overview, incidents list (filters, paging) | P4 | | |
| D2 | Incident detail: live stream, graph, timeline, evidence, report | P4 | | |
| D3 | Approve/undo UX with live status | P4 | | |
| D4 | Lab page | P4 | | |
| E1 | S1–S3 + benign set + receiver | Integrator | | |
| E2 | Benchmark results stored and shown | Integrator | | |
| E3 | Demo rehearsed ≤ 4 min, backup video recorded | Team | | |

## 13.6 Cut list (if behind schedule, cut in this order)

1. Lab page in the dashboard (show benchmark as a slide instead).
2. S2 and S3 (keep S1 + B4/B5 only).
3. Hosts pages.
4. Verifier (keep validator!).
5. remove_persistence and quarantine undo.
6. Graph auto-layout polish (keep timeline).

**Never cut:** S1 end-to-end, evidence links, validator, approve → real action, rules-only fallback.

## 13.7 Fallbacks for demo day

- **Network fails:** single-laptop mode. Server, dashboard and agent all on Laptop A (`SENTINEL_SERVER_URL=http://127.0.0.1:8000`), receiver on Laptop A port 9000 bound to its LAN/hotspot IP. Block action is port-scoped (9000), so the server is not affected.
- **AI API fails:** rules-only mode (automatic).
- **Everything fails:** backup screen recording of a full successful run, recorded at C5.

## 13.8 Troubleshooting quick table

| Symptom | Check |
|---|---|
| No events on server | Agent running as Admin? `Get-WinEvent` shows Sysmon events? Server URL and token right? Firewall 8000 open on Laptop B? |
| No 4663 events | `auditpol` "File System" success enabled? SACL on canary folder (`Get-Acl -Audit`)? |
| Dashboard not live | `NEXT_PUBLIC_WS_URL` correct? CORS origins include the dashboard URL? |
| Investigation stuck | Server logs; API key; `LLM_TIMEOUT_S`; try `POST /investigate` again |
| Action failed | Agent console shows safety reason; target still exists? |
| Laptops can't reach each other | Same hotspot? Network profile Private? Ping by IP |

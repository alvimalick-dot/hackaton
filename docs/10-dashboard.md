# 10. Person 4: Dashboard (`/dashboard`)

**Goal:** the web app the IT admin uses. It must make the AI's work **visible and trustworthy**: live investigation steps, attack graph, timeline, clickable evidence, and one-click approve/undo of response actions. This is what the judges look at, so polish matters.

## 10.1 Prerequisites and scaffold

Base tools (5.2): Node ≥ 20, npm. Then:

```powershell
npx create-next-app@latest dashboard --ts --tailwind --eslint --app --src-dir --import-alias "@/*" --use-npm
cd dashboard
npx shadcn@latest init
npx shadcn@latest add button card badge table tabs dialog sheet dropdown-menu select input tooltip separator scroll-area skeleton sonner progress
npm i @xyflow/react @dagrejs/dagre lucide-react date-fns swr
```

`.env.local`: `NEXT_PUBLIC_API_URL`, `NEXT_PUBLIC_WS_URL`, `NEXT_PUBLIC_MOCK` (5.8). Run: `npm run dev` (port 3000).

## 10.2 Structure

```
dashboard/src/
  app/
    layout.tsx               dark theme, sidebar, top bar, toaster
    page.tsx                 → redirect to /overview
    overview/page.tsx
    incidents/page.tsx
    incidents/[id]/page.tsx
    hosts/page.tsx
    hosts/[id]/page.tsx
    lab/page.tsx
  components/
    layout/ Sidebar, TopBar (WS status dot, LLM mode badge from /health)
    common/ SeverityBadge, StatusBadge, VerdictBadge, ConfidenceMeter, EventIdLink, RelativeTime, EmptyState
    incident/ IncidentHeader, InvestigationStream, StepCard, TimelineView, AttackGraph, GraphNode,
              EvidenceTable, EventDrawer, ResponsePanel, ActionCard, ReportView, ExecutiveSummary
    overview/ KpiCard, SeverityBar, RecentIncidents, HostsList
  lib/
    contracts.ts   TypeScript mirror of section 6 (exact snake_case names)
    api.ts         typed fetch functions for every endpoint in 6.4; throws ApiError with the 6.1 error shape
    ws.ts          singleton WebSocket client: reconnect with backoff 1→10 s, subscribe(type, handler)
    hooks.ts       useOverview, useIncidents(filters), useIncident(id), useSteps(id), useGraph(id) … (SWR + WS-driven mutate)
    format.ts      dates, durations, basename()
  mocks/           mock data built from fixtures/scenario_invoice.json + a sample Report; scripted step replay
```

## 10.3 Visual design

- Dark "security operations" theme: background `slate-950`, cards `slate-900` with `slate-800` borders, text `slate-100/400`. Font: Geist or Inter.
- Severity colours (use everywhere, consistently): critical `red-500`, high `orange-500`, medium `amber-400`, low `sky-400`, info `slate-400`.
- Verdict: malicious red, suspicious amber, benign green, inconclusive slate.
- Status chips: new, investigating (animated pulse), awaiting_approval (amber), contained (green), resolved (slate), false_positive (slate, struck).
- Icons (lucide): process `Cpu`, file `FileText`, ip `Globe`, domain `Link`, registry `KeyRound`, host `Monitor`; step kinds: plan `ListChecks`, tool_call `Wrench`, tool_result `FileSearch`, hypothesis `Lightbulb`, validation `ShieldCheck`, verification `Scale`, report `FileCheck2`, error `AlertTriangle`.
- Every event ID shown anywhere is an `EventIdLink` that opens the `EventDrawer` (fetches `/events/{id}`, shows fields and raw JSON). **This is how judges see that every claim is backed by real evidence.**

## 10.4 Pages

**Overview** (`/overview`): KPI cards (Hosts online x/y, Open incidents, Pending approvals, Mean time to report); severity distribution bar; recent incidents (5, linked); hosts list with online dots and risk. A toast on `incident.created`: "New critical incident on Sara-Finance-PC: View".

**Incidents** (`/incidents`): filter bar with dropdowns (status, severity, host) + search box; table columns: number (link), title (link), severity, status, verdict, confidence, host, alerts, created (relative); server-side pagination and sort via query params; rows update live on `incident.created/updated`.

**Incident detail** (`/incidents/[id]`): the hero screen.

```
┌ IncidentHeader: INC-0001 · title · Severity · Status · Host · Verdict + ConfidenceMeter ─────────────┐
│ buttons: Re-investigate · Mark resolved · False positive                                           │
├──────────────────────────────── 60% ─────────────────────────┬────────── 40% (sticky) ─────────────┤
│ Tabs: Investigation | Timeline | Attack graph | Evidence | Report │ ExecutiveSummary card            │
│                                                                   │ ResponsePanel: ActionCards       │
│ Investigation = live StepCards, newest at bottom, auto-scroll     │  type icon · target · reason     │
│  - tool_call: tool name + inputs, collapsible evidence lines       │  risk · reversible badge          │
│  - hypothesis: text + confidence change arrow                     │  evidence links                  │
│  - validation / verification: highlighted green/amber panel       │  [Approve] [Reject] → status bar │
│  - "Investigating…" skeleton while status=investigating           │  → Undo (if reversible+succeeded)│
└───────────────────────────────────────────────────────────────────┴──────────────────────────────────┘
```

- **Timeline:** vertical list; time, icon, summary, rule badges, EventIdLink; entries `in_report` highlighted.
- **Attack graph:** React Flow with dagre left-to-right layout; custom node per NodeType with severity border; animated edges for `connected`; click a node → side sheet with its events. Fit view on load; minimap; controls.
- **Evidence:** paginated table of scope events with event_type filter; click row → EventDrawer.
- **Report:** printable view of the Report: verdict, confidence, executive and technical summary, findings (confirmed vs hypothesis badges, evidence links), timeline, affected assets, alternative explanations, missing evidence, verification panel (before → after confidence, issues), validation notes, user guidance, usage (model, tokens, duration), `mode` badge ("AI" or "Rules-only"). "Export PDF" button uses `window.print()` with print CSS.
- **Approve flow:** confirm dialog showing exactly what will happen ("Block outbound connections from Sara-Finance-PC to 192.168.43.50:9000. Reversible."). Then optimistic status "approved" → live updates `sent` → `succeeded/failed`. Disabled buttons while pending.

**Hosts** (`/hosts`, `/hosts/[id]`): table with status, IP, agent version, last seen, open incidents; detail shows recent incidents.

**Lab** (`/lab`): latest benchmark run: summary (detection rate, false positives, mean time to alert, mean time to report, verdict accuracy) and a per-scenario table.

## 10.5 Live data rules

- On WS message: `incident.*` → mutate incidents list and that incident; `investigation.step` → append to steps (ignore duplicates by `seq`); `report.ready` → refetch report + incident + actions; `action.updated` → update the ActionCard; `host.updated` → hosts.
- On WS reconnect → refetch everything visible. Show connection dot (green/amber/red) in TopBar.
- Steps also fetched via `GET /steps?after_seq=` on page load, so opening a running investigation shows history.

## 10.6 Mock mode (build first, so you are never blocked)

`NEXT_PUBLIC_MOCK=true` makes `api.ts` return data from `src/mocks/` and makes `ws.ts` replay a scripted sequence: incident.created → 12 investigation steps (1.5 s apart) → report.ready → (after approve click) action.updated sent → succeeded. Build mocks from `fixtures/scenario_invoice.json` plus a hand-written sample Report that follows 6.3. Switch to live by setting it to `false`; no other code changes.

## 10.7 Milestones

| # | Milestone | Time | Test |
|---|---|---|---|
| M1 | scaffold, theme, layout, contracts.ts, api.ts, mocks | 60 m | app runs in mock mode |
| M2 | incident detail: header, investigation stream, response panel (mock replay) | 90 m | replay looks great end to end |
| M3 | attack graph + timeline + evidence + EventDrawer | 75 m | click any event ID anywhere → drawer |
| M4 | report view + print | 30 m | printable report |
| M5 | overview, incidents list (filters, paging), hosts, lab | 60 m | all pages render |
| M6 | switch to live API + WS; fix contract mismatches | 45 m | real fixture load on server shows live |

## 10.8 Done checklist

- [ ] Every page works in mock and live modes.
- [ ] Live investigation steps appear within 1 s of the server emitting them.
- [ ] Approve → succeeded visible without refresh; Undo works.
- [ ] Every event ID is clickable; no dead links; no console errors.
- [ ] Looks good at 1920×1080 and 1366×768 (projector). Text readable from the back of a room (base 15–16 px on the incident page).
- [ ] `npm run build` passes; `npm run lint` clean.

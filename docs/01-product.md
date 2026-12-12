# 1. The problem, the customer and the product

## 1.1 One-line pitch

> **Mid-size companies have security tools that raise alerts, but no security team to investigate them. SENTINEL is an AI security analyst that watches every company computer, investigates suspicious activity on its own, proves what happened with real evidence, and fixes it with one click from the IT admin.**

## 1.2 The problem

Every computer already records what happens on it: which programs start, who started them, which files they touch, where they connect. Big companies pay for endpoint security (EDR) products and employ analysts around the clock to watch these signals and investigate alerts.

Mid-size organisations (roughly 20–500 employees) cannot do this:

- They have **valuable data**: client files, patient records, finance and bank access, company email.
- They are **real targets**: ransomware, password and session stealers, malicious invoice attachments, poisoned downloads.
- They have **one IT person or an outsourced IT provider**, and **no security analyst**.
- When an alert fires, nobody has the time or skill to answer the four questions that matter:
  1. *Is this real or a false alarm?*
  2. *What exactly happened, step by step?*
  3. *What was affected?*
  4. *What should I do right now?*

The gap is not detection. The gap is **investigation and response**.

## 1.3 Who the customer is

| Segment | Needs SENTINEL? | Why |
|---|---|---|
| Single shop / home user | No | Windows Defender is enough; won't pay |
| Large enterprise | No | Already has EDR plus a 24/7 security team |
| **Mid-size organisation (20–500 staff)**: law firms, clinics, accounting firms, schools, software houses, logistics, NGOs | **Yes** | Valuable data, real attackers, no analyst |
| **IT service providers (MSPs)** managing many small companies | **Yes** | Hundreds of alerts per day across clients, cannot hire enough analysts |

**The buyer is the person responsible for many computers** (the IT admin or the IT service provider), not the employee at the PC. The employee never interacts with SENTINEL; it runs silently. The admin uses the dashboard.

## 1.4 The product

SENTINEL has three parts:

1. **Endpoint Agent** (small Windows program on every PC). Reads real Windows security telemetry (Sysmon + Windows audit events), runs fast detection rules locally, sends events and alerts to the SENTINEL server, and executes approved response actions.
2. **SENTINEL Server** (cloud / company server). Stores events, groups alerts into incidents, builds attack graphs and timelines, and runs the **AI Investigator**, which investigates each incident like a human analyst: it plans, pulls evidence with tools, forms a hypothesis, tries to disprove it, and writes an evidence-linked report with recommended actions.
3. **Admin Dashboard** (web app). Shows all computers and incidents, the live investigation, the attack graph, the timeline, the evidence, and the response actions waiting for approval, with one-click approve and undo.

## 1.5 What makes SENTINEL different

| Typical "AI security" tool | SENTINEL |
|---|---|
| Sends logs to an LLM and asks "is this an attack?" | **Rules detect, AI investigates, code verifies, human approves** |
| AI summary with no proof | **Every finding cites real event IDs**; the server checks the citations exist |
| AI states one conclusion | **Self-verification**: a second pass tries to disprove the conclusion and looks for missing evidence |
| Alert only | **Response**: kill process, block connection, quarantine file, remove persistence, all **reversible** with Undo |
| Needs a SIEM and an analyst | **Install one agent per PC**; the AI is the analyst |
| Demo on fake logs | **Real Windows telemetry from real (safe) attack simulations**, with measured detection results |

Honest positioning: large vendors offer AI-assisted security for enterprises. SENTINEL targets the organisations they don't serve well, and differs in **evidence-verified, self-checking investigation with reversible response**.

## 1.6 Scope

### In the hackathon MVP
- Windows agent: Sysmon + Security audit ingestion, 7 detection rules, event shipping, command execution (4 actions + undo).
- Server: REST API, SQLite, incident grouping, attack graph, timeline, command queue, WebSocket live updates.
- AI Investigator: tool-using LLM loop, evidence validation, verifier pass, structured report, rules-only fallback.
- Dashboard: overview, incidents list, incident detail (live investigation, timeline, graph, evidence, response, report), hosts, lab results.
- Lab: 3 safe attack simulations + benign activity set + benchmark runner.

### Explicitly out of scope (say "roadmap" if asked)
Multi-tenant SaaS, user login/SSO, macOS/Linux agents, kernel drivers, real threat-intel feeds, network isolation, auto-response without approval, mobile app.

## 1.7 Business model (for the Impact & Viability score)

- **Per-endpoint subscription**, e.g. a few dollars per PC per month, sold to organisations directly or through IT service providers.
- **AI cost is small** because rules filter millions of events; the LLM runs only when an incident is opened (a few times per week per PC). See section 8.9 for the cost estimate.
- **Growth path:** single office → multi-office dashboard → MSP console managing many client companies → on-premise/offline AI edition for regulated sectors (healthcare, government).

## 1.8 How we map to the judging criteria

| Criterion (weight) | How SENTINEL scores |
|---|---|
| Innovation (20%) | Evidence-verified, self-disproving AI investigation; reversible human-approved response; rules + AI hybrid |
| Impact & Viability (25%) | Real, underserved buyer (mid-size orgs, MSPs), clear pricing, clear growth path |
| Technical Execution (25%) | Real OS telemetry, real detection, real LLM tool-calling, real response on a real PC, measured benchmark |
| AI & Partner Tools (15%) | LLM agent with tools, verifier, structured outputs; built with Kiro (spec-driven); Paranine integrated where it fits (confirm at event) |
| Demo (15%) | Live: attack runs → SENTINEL investigates → admin approves → attack stopped → report |

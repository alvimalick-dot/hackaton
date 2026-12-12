# 14. Timeline, progress tracking and working rhythm

Plan assumes a **24-hour** build. For a different length, scale the hours proportionally but keep the checkpoint order.

## 14.1 Hour-by-hour

| Hour | Person 1 (Agent) | Person 2 (Investigator) | Person 3 (Backend) | Person 4 (Dashboard) | Integrator |
|---|---|---|---|---|---|
| H0–1 | Kickoff prompt; prerequisites; Sysmon config | Kickoff; prerequisites; read fixture spec | **shared + fixtures (45 m)** | Kickoff; scaffold, theme | Repo ready; merge C0; network + key check |
| H1–4 | M1 register, M2 collector | M1 tools, M2 fallback | M1 app, M2 agent endpoints | M1 mocks, M2 incident page | Receiver; S1 simulation; **C1 at H4** |
| H4–8 | M3 normalizer, M4 rules | M3 loop (fake LLM), M4 live prompts, M5 validator | M3 incidents, M4 graph, M5 runner + WS | M2 cont., M3 graph/timeline/evidence | Canary + S1 end-to-end trial; **C2 at H8** |
| H8–12 | M5 shipper, M6 actions | M6 verifier, M7 server hand-off | M6 actions/commands | M4 report, M6 live switch | **C3 at H12 (full loop)** |
| H12–16 | M7 scripts; fix bugs from C3 | prompt tuning on S1–S3 + benign | M7 overview, feedback, lab | M5 other pages; polish | S2, S3, benign set, benchmark runner; **C4 at H16** |
| H16–20 | Hardening, edge cases | Injection test, cost/latency tuning | Hardening, tests | Projector polish, approve UX | Benchmark rounds; slides; **C5 freeze at H20** |
| H20–22 | Rehearsal support | Rehearsal support | Rehearsal support | Rehearsal support | Record backup video; rehearse ×2 |
| H22–24 | Buffer / sleep in shifts | | | | Final rehearsal; submit |

Rule: **nobody codes new features after H20.** Only fixes approved by the integrator.

## 14.2 `STATUS.md` (progress board)

Each person updates their block at least every 2 hours and at every checkpoint:

```
## Person 1 — Agent            updated: H6:10
Done:     M1, M2, M3
Doing:    M4 rules (R-005 window logic)
Blocked:  none
Next:     M5 shipper
Contract questions: none
```

The integrator keeps the acceptance matrix (13.5) at the top of `STATUS.md`.

## 14.3 Working with your AI assistant

1. Give it the kickoff prompt (0.3). Let it check prerequisites first.
2. Work **one milestone at a time**: "Build milestone M2 from docs/07-agent.md section 7.9. Then run its test."
3. After each milestone: run tests yourself, look at the output, commit, update STATUS.md.
4. If the AI suggests changing a contract or editing another folder, say no and tell the integrator.
5. If the AI is stuck for more than 20 minutes on one problem, ask a teammate or the integrator; don't burn an hour.
6. Keep prompts short and specific; refer to section numbers instead of re-explaining.
7. In Kiro, generate a spec per milestone from the blueprint section and execute its tasks; keep the specs (judges like seeing them).
8. Never paste API keys into an AI chat.

# 15. Pitch, demo script and judge Q&A

## 15.1 Demo script (4 minutes)

| Time | Who / what is on screen | Say |
|---|---|---|
| 0:00 | Title slide | "Every mid-size company has antivirus. Almost none have a security team. When an alert fires, nobody knows what happened or what to do. SENTINEL is that security team." |
| 0:25 | Dashboard overview, host Sara-Finance-PC online | "This is a real Windows laptop: Sara in finance. SENTINEL's agent reads real Windows security telemetry. No fake logs." |
| 0:45 | Laptop A: double-click `Invoice_2026_0412.pdf.exe`; receiver on Laptop C starts showing beacons | "Sara opens an invoice from an email. It's our harmless simulation of a credential-stealing attack: it opens files with passwords and calls home." |
| 1:05 | Toast: new critical incident; open it; investigation streaming | "In seconds, rules raise the alarm, and the AI starts investigating by itself. Watch it plan, pull the process tree, check whether this program has ever run here, check the IP…" |
| 1:45 | Hypothesis step, then verification step | "It forms a hypothesis, then a second AI pass tries to *disprove* it. Every claim links to a real Windows event." Click an event ID to show the raw event. |
| 2:15 | Attack graph + executive summary | "Here's the whole attack: invoice → hidden PowerShell → password files → attacker server. And a plain-language summary for the IT admin." |
| 2:35 | Approve "Kill process" and "Block connection" | "SENTINEL never acts alone. The admin approves." Receiver beacons **stop**. "The attacker is cut off. And every action can be undone." |
| 3:00 | Report tab | "A full incident report with what to do next: rotate these credentials." |
| 3:15 | Lab page / slide with benchmark table | "We ran N real attack simulations and benign activities: detection rate X, false positives Y, mean time to report Z seconds." (real numbers only) |
| 3:40 | Closing slide | "Rules detect. AI investigates. Code verifies. Humans approve. Everything is reversible. SENTINEL: the security team every company can afford." |

## 15.2 Judge Q&A (prepare these answers)

**"Why not just Windows Defender?"** Defender blocks known bad files. SENTINEL watches behaviour chains, explains what happened in plain language, shows evidence, lists the impact, and runs reversible responses. It works alongside Defender.

**"Why not CrowdStrike or Microsoft's security AI?"** Those are built for enterprises with security teams and big budgets. Our buyer is the mid-size company or IT provider with no analyst; the AI *is* the analyst, and every conclusion is verifiable.

**"What if the AI is wrong?"** It is never trusted alone: rules detect, the AI must cite real events, a validator rejects unproven claims and unsafe actions, a verifier tries to disprove the conclusion, a human approves, and actions are reversible. If the AI is unavailable, rules-only mode still works. We measured false positives (show B4/B5).

**"Can an attacker trick the AI?"** Attacker-controlled text is treated as untrusted data, the AI cannot execute anything, actions are allowlisted and checked three times, and we tested a prompt-injection attempt.

**"Is the attack real?"** The behaviour is real (real processes, real file access, real network connections, real Windows logs); the intent is simulated so it's safe. That's how security teams test defences.

**"What does the AI cost?"** The AI runs only when an incident opens, not on every event. We measured about X tokens per investigation, roughly $Y on the top model and around a cent on the small model. A few incidents per PC per month cost far less than a subscription.

**"How does it scale?"** One agent per PC, central server, multi-tenant dashboard for IT providers next; cheap model for low-severity triage, strong model for critical incidents.

**"Where is the AI and where are the partner tools?"** AI: tool-using investigator, verifier, structured reports. Kiro: we built the product spec-driven from this blueprint (show `.kiro/specs`). Paranine: describe how it was integrated (confirm at the event).

**"What would you build next?"** Windows service with tamper protection, macOS/Linux agents, threat-intel enrichment, MSP multi-tenant console, offline/local model option for regulated sectors.

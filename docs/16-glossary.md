# 16. Glossary

| Term | Meaning |
|---|---|
| Agent (endpoint agent) | Our small program on each PC that collects telemetry and executes approved actions |
| Alert | Output of a detection rule; one suspicious observation |
| Allowlist | Things marked as normal (by admin feedback) that rules and AI should not flag |
| Attack graph | Picture of processes, files, IPs and registry keys connected by what happened between them |
| Beacon | A small "I'm alive" network message malware sends to its controller; our simulations send harmless ones |
| Canary file | Bait file with fake secrets; any access is suspicious |
| C2 (command and control) | The attacker's server that malware talks to |
| Detection rule | A fast condition over events that raises an alert |
| EDR | Endpoint Detection and Response: security products that watch PCs and respond |
| Event ID (Windows) | Number identifying the kind of log event (Sysmon 1 = process created) |
| `event_id` (ours) | Our unique ID for one normalized event, cited as evidence |
| Exfiltration | Sending stolen data out |
| False positive | An alert on something harmless |
| Incident | A group of related alerts on one host that is investigated as one case |
| IOC | Indicator of compromise: a file hash, IP or domain linked to an attack |
| LOLBin | "Living off the land" binary: a legitimate Windows tool (PowerShell, cmd) abused by attackers |
| MITRE ATT&CK | Public catalogue of attacker techniques with IDs like T1059 |
| MSP | Managed Service Provider: company that runs IT for other companies |
| Persistence | Making malware survive reboot (e.g. Run registry key) |
| ProcessGuid | Sysmon's unique ID for a process; reliable for correlation, unlike PID |
| Prompt injection | Text that tries to give an AI new instructions; here, attacker text inside evidence |
| Quarantine | Moving a suspicious file to a locked folder instead of deleting it |
| SACL | System Access Control List: audit rules on a file or folder that make Windows log access |
| SOC | Security Operations Center: the team that watches alerts |
| Sysmon | Free Microsoft tool that logs detailed process, network, file and registry activity |
| Telemetry | Data a system records about what happens on it |
| Verifier | Our second AI pass that tries to disprove the investigation's conclusion |
| Validator | Our deterministic code that checks every citation and action |

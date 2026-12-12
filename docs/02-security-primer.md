# 2. Security primer: how attacks really look on a PC

This section is for team members (and AIs) new to security. Read it once; it makes every other section make sense.

## 2.1 The attack chain in plain words

Almost every attack on an office PC follows the same steps. Industry calls the catalogue of these steps **MITRE ATT&CK**; each step has a technique ID (e.g. T1059 = "Command and Scripting Interpreter").

| Step | Plain meaning | Example | What Windows can record |
|---|---|---|---|
| 1. Initial access | Getting onto the PC | User opens a fake invoice attachment | Process start of the attachment (Sysmon 1) |
| 2. Execution | Running attacker code | Attachment starts a hidden PowerShell | Process start with parent/child (Sysmon 1) |
| 3. Persistence | Surviving a reboot | Adds itself to the "Run" registry key | Registry value set (Sysmon 13) |
| 4. Credential access / collection | Grabbing valuable data | Opens files holding passwords or keys | File access audit (Security 4663) |
| 5. Command & control / exfiltration | Talking to the attacker | Connects to an unknown server and uploads | Network connection (Sysmon 3), DNS (Sysmon 22) |
| 6. Impact | Damage | Encrypts or renames many files | Burst of file create/delete (Sysmon 11/23/26) |

## 2.2 The telemetry: the "CCTV cameras"

**Sysmon** (System Monitor) is a free Microsoft Sysinternals tool. Once installed it writes detailed events into the Windows event log channel `Microsoft-Windows-Sysmon/Operational`. The events SENTINEL uses:

| Sysmon Event ID | Meaning | Key fields |
|---|---|---|
| 1 | Process created | Image, CommandLine, ParentImage, ParentCommandLine, ProcessGuid, ParentProcessGuid, ProcessId, User, Hashes |
| 3 | Network connection | Image, ProcessGuid, DestinationIp, DestinationPort, DestinationHostname, Protocol |
| 11 | File created | Image, ProcessGuid, TargetFilename |
| 13 | Registry value set | Image, ProcessGuid, TargetObject, Details |
| 22 | DNS query | Image, ProcessGuid, QueryName, QueryResults |
| 23 / 26 | File deleted (archived / detected) | Image, ProcessGuid, TargetFilename |
| 5 | Process terminated | Image, ProcessGuid |

**Important:** Sysmon does **not** record file *reads*. To see who opens a sensitive file, SENTINEL uses Windows' built-in **object access auditing**: we turn on the "File System" audit policy and put an audit rule (SACL) on a folder of **canary files** (bait files with fake secrets). Any process opening them creates **Security log event 4663** with the process name and ID.

**ProcessGuid** is a unique ID Sysmon gives every process. Always correlate with ProcessGuid, never only with ProcessId (PIDs are reused by Windows).

## 2.3 Detection: the "alarm"

A **detection rule** is a simple, fast condition over events, for example:

- "A program running from the Downloads folder started PowerShell."
- "PowerShell was started with a hidden window or encoded command."
- "Any process other than the allowed ones opened a canary file."
- "A command interpreter connected to an IP address on the internet."
- "One process created/deleted more than 50 files in 30 seconds."

Rules are cheap and instant, so they run on every event. They produce **alerts**. Alerts are noisy and lack context; that is why investigation is needed.

## 2.4 Investigation: the "security guard"

An analyst who receives an alert asks:

1. What process triggered it? Who is its parent? Grandparent? (**process tree**)
2. What did that process and its children do: files, registry, network? (**activity**)
3. When did it start, what happened in order? (**timeline**)
4. Has this program ever run on this PC before? Is it normal here? (**baseline**)
5. Is the destination IP known or new? Internal or internet? (**reputation**)
6. Could this be legitimate (a software update, an admin script)? (**alternative explanations**)
7. What was affected: which files, which accounts, which hosts? (**impact**)
8. What should be done, and what does each action break? (**response**)

SENTINEL's AI Investigator does exactly these steps with tools, and must cite the event that proves each claim.

## 2.5 Response: "lock the door"

| Action | What it does on Windows | Undo |
|---|---|---|
| Kill process | Terminates the process (and optionally its children) | Not reversible (shown to admin) |
| Block connection | Adds an outbound Windows Firewall rule for the IP (and port) | Delete the firewall rule |
| Quarantine file | Moves the file to a locked quarantine folder, records its original path and hash | Move it back |
| Remove persistence | Backs up then deletes a Run-key registry value | Restore the value from backup |

## 2.6 Why we simulate instead of using real malware

Real malware is dangerous and illegal to spread. Security teams test defences with **attack simulations**: harmless programs that perform the *same observable behaviour* (process chains, file access, connections) without doing damage. Our simulations only touch files they created themselves or canary files with fake values, and only talk to a server our team owns. See section 11.

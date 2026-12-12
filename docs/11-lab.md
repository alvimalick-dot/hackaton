# 11. Attack-simulation lab and benchmark (`/lab`, Integrator + Person 1)

**Goal:** produce **real telemetry from harmless simulations** on the demo laptop, prove SENTINEL detects, investigates and stops them, and measure it with numbers.

## 11.1 Safety rules (no virtual machine)

We have no VM, so safety comes from **how the simulations are designed**:

1. Run simulations **only on Laptop A** (the demo laptop), ideally in a separate Windows user account created for the demo ("sara").
2. Simulations only touch: `C:\SentinelLab\` (files they or the setup script created), one helper script in `%TEMP%`, and HKCU Run values whose names start with `SentinelSim`. Nothing else.
3. Simulations **never send file contents anywhere.** Network traffic is only a small beacon message (`{"sim": "S1", "beacon": 3, "host": "..."}`) to **our own** receiver on Laptop C.
4. Canary files contain only obviously fake values beginning with `FAKE-CANARY-`.
5. Every scenario has a cleanup, and `lab/reset-lab.ps1` returns the laptop to a clean state (kills sims, deletes helper files, removes `SentinelSim*` Run values, restores dummy documents, deletes `SENTINEL-*` firewall rules).
6. The integrator reviews every simulation's code before it is run.
7. Before the event, create a restore point on Laptop A (`Checkpoint-Computer -Description "pre-sentinel"`, Admin, System Protection enabled).
8. Windows Defender may flag the simulations because they *behave* suspiciously. That is fine (it shows the behaviour is realistic). If it blocks the demo, add a Defender exclusion **only** for `C:\SentinelLab\sims\` and remove it after the event.
9. Optional extra isolation: Windows 11 Pro includes **Windows Sandbox** (Settings → Optional features). Not required.

## 11.2 Scenarios

Each simulation is a small Python program packaged with PyInstaller (`pyinstaller --onefile`) so it runs as a realistic `.exe` from the Downloads folder. Built executables live in `C:\SentinelLab\sims\` and are copied to `Downloads` by the scenario runner.

### S1: Fake invoice credential theft (the hero demo)
- Executable name: `Invoice_2026_0412.pdf.exe` (disguised double extension), run from Downloads.
- Behaviour: writes a helper PowerShell script to `%TEMP%\inv_helper.ps1`, launches it with `powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File ...`. The helper **opens and reads** the files in `C:\SentinelLab\canary\` (discarding the contents) and then sends a beacon to `SIM_RECEIVER_URL` every 10 s for up to 2 minutes.
- Expected alerts: R-007, R-001, R-002, R-003, R-004.
- Expected verdict: malicious, confidence ≥ 0.8.
- Expected actions: kill powershell (and invoice if alive), block receiver IP:9000, quarantine the invoice exe and helper script. User guidance: rotate the (fake) credentials found in the canary files.
- Proof on stage: receiver window shows beacons, then **stops** after "Block connection" is approved.

### S2: Mass file modification (ransomware-like behaviour)
- Setup (before the demo): `reset-lab.ps1` creates 200 dummy `.txt` files in `C:\SentinelLab\documents\`.
- Executable: `Payroll_Update.exe` from Downloads. Behaviour: for each dummy file, writes a copy named `<name>.simlocked` containing the text `SENTINEL SIMULATION` and deletes the original, about 20 files per second, **only inside `C:\SentinelLab\documents\`**.
- Expected alerts: R-005 (critical). Expected verdict: malicious. Expected actions: kill process, quarantine executable.
- Cleanup: reset script restores the dummy files.

### S3: Persistence
- Executable: `Setup_Helper.exe` from Downloads. Behaviour: adds HKCU Run value `SentinelSimUpdater` pointing to `C:\Windows\System32\notepad.exe`, then starts `cmd.exe /c echo sentinel-sim` once.
- Expected alerts: R-006, R-001. Expected verdict: suspicious or malicious. Expected action: remove_persistence (reversible).
- Cleanup: reset removes the value.

### Benign set (false-positive test)
| ID | Activity | Expected |
|---|---|---|
| B1 | Open Notepad, Excel, Chrome; browse 2 sites | no incident |
| B2 | In a visible terminal: `git status`, `npm --version`, `winget --version` | no incident |
| B3 | Copy 20 files into Documents | no incident (below threshold) |
| B4 | User runs a backup script from Windows Terminal: `powershell -ExecutionPolicy Bypass -File C:\SentinelLab\benign\backup.ps1` (copies files inside the lab) | R-002 may fire; AI should conclude **benign or inconclusive** with low confidence |
| B5 | Open a canary file from Explorer with Notepad (an admin checking it) | R-003 fires; AI should note a user-initiated Notepad open, verdict **suspicious, low confidence**, not malicious |

B4 and B5 are the "honest" tests: they show the AI can say "this is probably fine".

## 11.3 Receiver (`lab/receiver/`, Laptop C)

Tiny HTTP server (Python standard library) on `0.0.0.0:9000`. `POST /beacon` prints a large coloured line, `BEACON #3 from SARA-FINANCE-PC (S1) at 10:00:16`, and appends to `beacons.log`. `GET /stats` returns counts per scenario (used by the benchmark to confirm blocking). Run it in a big terminal window during the demo.

## 11.4 Scenario runner and benchmark (`lab/bench/`)

`run_scenario.py <S1|S2|S3|B1..B5>` copies the exe to Downloads and launches it as the user (or performs the benign activity), returns the start time.

`run_bench.py --rounds 3`:
1. For each round and each scenario: reset lab → note start time → run scenario → poll `GET /incidents?host_id=...` until an incident created after start time has a report (timeout 120 s) → record results → reset.
2. Per run record: scenario, expected_rules, fired_rules, detected (bool), time_to_first_alert_s, time_to_report_s, verdict, expected_verdict, verdict_correct, expected_actions ⊆ proposed (bool), citations_valid_ratio (from validation_notes), report mode, tokens.
3. Post the run to `POST /api/v1/lab/runs`; the dashboard Lab page shows it.

## 11.5 Metrics to show judges

| Metric | Definition |
|---|---|
| Detection rate | attack runs with an incident containing the expected rules / attack runs |
| False-positive rate | benign runs producing an incident with verdict malicious, or suspicious with confidence ≥ 0.5 / benign runs |
| Verdict accuracy | runs with the expected verdict / all runs |
| Mean time to alert / to report | seconds from scenario start |
| Citation validity | valid cited events / cited events (before validator) |
| Action correctness | runs where expected actions were proposed and no invalid ones |
| Cost per investigation | mean tokens × price |

Report only what you measured. If something fails, say so: an honest table beats a perfect one.

## 11.6 Optional: Atomic Red Team

Red Canary's Atomic Red Team is an open library of small tests mapped to MITRE ATT&CK, run with the `Invoke-AtomicRedTeam` PowerShell module. Only if time allows, **on Laptop A only**: read each test's YAML first, choose low-impact tests that have cleanup commands (for example a basic PowerShell execution test or a Run-key persistence test), run the cleanup after each, and add the results as extra benchmark rows. Skip anything that touches real credentials, security settings or other machines.

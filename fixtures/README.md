# Fixtures

`scenario_invoice.json` — the demo scenario from `docs/06-contracts.md` §6.8, shape
`{"host": Host, "events": [NormalizedEvent], "alerts": [Alert]}`. It validates against
`sentinel_shared.models.Fixture`.

Base time T = `2026-12-13T10:00:00.000Z`, host `Sara-Finance-PC`, user `FINCORP\sara`.

| Row | event_id | What |
|---|---|---|
| e01 | `evt_31e3f88ed91a562d9f3c5a5e7eeea537` | explorer → Invoice_2026_0412.pdf.exe (R-007) |
| e02 | `evt_a57e056f5536566ca9d03212f074010a` | Invoice creates `%TEMP%\inv_helper.ps1` |
| e03 | `evt_4b7a7b07a7cf584cbc611045fc113a8f` | Invoice → hidden powershell.exe (R-001, R-002) |
| e04 | `evt_4a15d2abf5e05ddc9b244918dddb219d` | powershell reads canary passwords.txt (R-003) |
| e05 | `evt_2840c79f83125099a0bfb5985850bfec` | powershell reads canary aws_credentials.txt (R-003) |
| e06 | `evt_a279e19d9e255cd4ab8fe56c1f67db1f` | powershell → 192.168.43.50:9000 (R-004) |
| e07 | `evt_cef17a69e5c35df491c29d8db6b32399` | repeat beacon (R-004) |
| e08 | `evt_8c9c300cb71c5eb893013814c673cfc7` | benign: chrome.exe start (T−120 s) |
| e09 | `evt_fe8a31692f885d2480d48558ed9772ad` | benign: chrome → 142.250.181.14:443 |
| e10 | `evt_2b6c5b5313d559a1b35d0dbded9f2780` | benign: EXCEL.EXE start |

Process GUIDs: explorer `…0001`, Invoice `…0002`, powershell `…0003`, chrome `…0004`,
Excel `…0005` (all `{5a1b2c3d-1111-6789-0000-00000000000N}`).

Alerts: R-007 (e01, medium), R-001 (e03, high), R-002 (e03, medium), R-003 (e04+e05,
critical), R-004 (e06, high).

Load it into a dev server: `POST /api/v1/dev/load-fixture?name=scenario_invoice`
(requires `SENTINEL_ENV=dev`).

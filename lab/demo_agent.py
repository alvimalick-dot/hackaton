"""SENTINEL demo agent simulator — performs NO real actions.

For demos without the real Windows agent: it keeps every registered host
online (heartbeat), long-polls each host's command queue and reports a
simulated success for every command, so approve → contained → undo can be
shown end to end. It never touches processes, files, firewall or registry.

Usage (repo root, venv active):  python lab/demo_agent.py
Reads SENTINEL_AGENT_TOKEN from the repo-root .env (never printed).
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = os.environ.get("SENTINEL_SERVER_URL", "http://localhost:8000").rstrip("/") + "/api/v1"


def _token() -> str:
    tok = os.environ.get("SENTINEL_AGENT_TOKEN", "")
    env = ROOT / ".env"
    if not tok and env.is_file():
        for line in env.read_text(encoding="utf-8").splitlines():
            if line.startswith("SENTINEL_AGENT_TOKEN="):
                tok = line.split("=", 1)[1].strip()
    if not tok:
        raise SystemExit("SENTINEL_AGENT_TOKEN missing (set it in .env)")
    return tok


TOKEN = _token()


def call(method: str, path: str, body: dict | None = None, timeout: float = 15) -> dict:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method)  # noqa: S310
    req.add_header("Content-Type", "application/json")
    req.add_header("X-Sentinel-Agent-Token", TOKEN)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read() or b"{}")


def now() -> str:
    ts = datetime.now(UTC)
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def describe(cmd: dict) -> str:
    t = cmd["target"]
    what = {
        "kill_process": f"terminated pid {t.get('pid')}",
        "block_connection": f"blocked {t.get('ip')}:{t.get('port')}",
        "quarantine_file": f"quarantined {t.get('path')}",
        "remove_persistence": f"removed Run value {t.get('value_name')}",
    }.get(cmd["action_type"], cmd["action_type"])
    if cmd["kind"] == "undo":
        what = "reverted: " + what
    return f"[SIMULATED] {what}"


def handle(cmd: dict) -> None:
    result = {
        "command_id": cmd["command_id"],
        "success": True,
        "message": describe(cmd),
        "undo_data": (
            None
            if cmd["kind"] == "undo"
            else {"simulated": True, "action_id": cmd["action_id"]}
        ),
        "executed_at": now(),
    }
    call("POST", f"/commands/{cmd['command_id']}/result", result)
    print(f"{cmd['kind']:8} {cmd['action_type']:20} -> {result['message']}", flush=True)


def main() -> None:
    print(f"Demo agent simulator (no real actions) polling {BASE}", flush=True)
    last_hb = 0.0
    while True:
        try:
            hosts = call("GET", "/hosts")["items"]
            if time.time() - last_hb > 10:
                for h in hosts:
                    call("POST", "/agents/heartbeat", {"host_id": h["host_id"], "ip": h["ip"]})
                last_hb = time.time()
            for h in hosts:
                for cmd in call("GET", f"/agents/{h['host_id']}/commands?wait=1")["commands"]:
                    handle(cmd)
            if not hosts:
                time.sleep(2)
        except (urllib.error.URLError, OSError, KeyError) as exc:
            print(f"server not reachable ({type(exc).__name__}); retrying", flush=True)
            time.sleep(3)


if __name__ == "__main__":
    main()

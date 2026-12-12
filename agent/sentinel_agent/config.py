"""Configuration and .env loading for the endpoint agent.

All values come from environment variables (docs/05-setup.md 5.8). We avoid
extra dependencies by parsing the repo ``.env`` ourselves.
"""

from __future__ import annotations

import os
import platform
import socket
from dataclasses import dataclass, field
from pathlib import Path

AGENT_VERSION = "0.1.0"


def _load_env_file(path: Path) -> None:
    """Load KEY=VALUE lines into os.environ without overriding existing values."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.split(" #", 1)[0].strip()  # drop trailing inline comment
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


def find_env_file(start: Path | None = None) -> Path | None:
    """Look for ``.env`` in cwd, then walk up a few levels, then the agent parent."""
    here = (start or Path.cwd()).resolve()
    for parent in [here, *here.parents][:4]:
        candidate = parent / ".env"
        if candidate.is_file():
            return candidate
    return None


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_float(name: str, default: float) -> float:
    value = os.environ.get(name)
    try:
        return float(value) if value is not None else default
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    value = os.environ.get(name)
    try:
        return int(value) if value is not None else default
    except ValueError:
        return default


def local_ip() -> str:
    """Best-effort LAN IP (no packets are actually sent)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return str(sock.getsockname()[0])
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def resolve_host_ip(host: str) -> str:
    """Resolve a hostname to an IP for the action allowlist; fall back to itself."""
    try:
        return socket.gethostbyname(host)
    except OSError:
        return host


def _server_host(server_url: str) -> str:
    # Strip scheme and path/port without importing urllib for one field.
    host = server_url.split("://", 1)[-1]
    host = host.split("/", 1)[0]
    if host.startswith("["):  # IPv6 literal
        return host[1:].split("]", 1)[0]
    return host.split(":", 1)[0]


@dataclass
class Config:
    server_url: str = "http://127.0.0.1:8000"
    agent_token: str = ""
    host_label: str = "Sara-Finance-PC"
    lab_root: str = r"C:\SentinelLab"
    quarantine_dir: str = r"C:\ProgramData\Sentinel\quarantine"
    state_path: str = r"C:\ProgramData\Sentinel\agent-state.json"
    spool_path: str = r"C:\ProgramData\Sentinel\spool.jsonl"
    poll_interval_s: float = 1.0
    ship_interval_s: float = 2.0
    heartbeat_s: float = 10.0
    allowlist_refresh_s: float = 60.0
    dry_run: bool = False
    batch_max: int = 500
    request_timeout_s: float = 15.0
    command_wait_s: int = 10
    agent_version: str = AGENT_VERSION
    hostname: str = field(default_factory=socket.gethostname)
    os_version: str = field(default_factory=platform.platform)
    ip: str = field(default_factory=local_ip)
    server_ip: str = ""

    def resolve(self) -> None:
        """Fill derived fields (server_ip) once the base values are known."""
        self.server_ip = resolve_host_ip(_server_host(self.server_url))

    @property
    def api_base(self) -> str:
        return self.server_url.rstrip("/") + "/api/v1"

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> Config:
        env_path = env_file or find_env_file()
        if env_path is not None:
            _load_env_file(env_path)
        cfg = cls(
            server_url=os.environ.get("SENTINEL_SERVER_URL", cls.server_url),
            agent_token=os.environ.get("SENTINEL_AGENT_TOKEN", ""),
            host_label=os.environ.get("SENTINEL_HOST_LABEL", cls.host_label),
            lab_root=os.environ.get("SENTINEL_LAB_ROOT", cls.lab_root),
            quarantine_dir=os.environ.get(
                "SENTINEL_QUARANTINE_DIR", cls.quarantine_dir
            ),
            state_path=os.environ.get(
                "SENTINEL_STATE_PATH", r"C:\ProgramData\Sentinel\agent-state.json"
            ),
            spool_path=os.environ.get(
                "SENTINEL_SPOOL_PATH", r"C:\ProgramData\Sentinel\spool.jsonl"
            ),
            poll_interval_s=_env_float("SENTINEL_POLL_INTERVAL_S", 1.0),
            ship_interval_s=_env_float("SENTINEL_SHIP_INTERVAL_S", 2.0),
            heartbeat_s=_env_float("SENTINEL_HEARTBEAT_S", 10.0),
            allowlist_refresh_s=_env_float("SENTINEL_ALLOWLIST_REFRESH_S", 60.0),
            dry_run=_env_bool("SENTINEL_DRY_RUN", False),
            batch_max=_env_int("SENTINEL_BATCH_MAX", 500),
            command_wait_s=_env_int("SENTINEL_COMMAND_WAIT_S", 10),
        )
        cfg.resolve()
        return cfg

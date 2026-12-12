"""Command safety checks (docs 6.6 and 7.8).

The server validates before sending; the agent re-checks before executing.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from sentinel_shared.enums import ActionType
from sentinel_shared.models import Command

from .paths import basename, is_protected_file_path, norm
from .process_table import ProcessTable

SHELL_BASENAMES = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
}

PROTECTED_PROCESS_BASENAMES = {
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "msmpeng.exe",
    "sysmon64.exe",
    "sysmon.exe",
}


@dataclass
class SafetyCheck:
    allowed: bool
    reason: str = ""


def _refuse(reason: str) -> SafetyCheck:
    return SafetyCheck(allowed=False, reason=reason)


def is_protected_process(
    image: str | None,
    pid: int | None = None,
    self_pid: int | None = None,
    process_table: ProcessTable | None = None,
) -> SafetyCheck:
    name = basename(image)
    if pid is not None and self_pid is not None and pid == self_pid:
        return _refuse("refusing to act on the agent's own process")
    if name in PROTECTED_PROCESS_BASENAMES:
        return _refuse(f"{name} is a protected process")
    if image and norm(image).startswith("c:\\windows\\") and name not in SHELL_BASENAMES:
        return _refuse("refusing to act on a Windows system binary")
    if process_table is not None and pid is not None:
        info = process_table.get(pid)
        if info is not None and info.image and image:
            if info.image.lower() != image.lower():
                return _refuse("pid currently belongs to a different image")
    return SafetyCheck(allowed=True)


def check_command(
    command: Command,
    *,
    server_ip: str | None,
    self_pid: int | None = None,
    protected_ips: set[str] | None = None,
    process_table: ProcessTable | None = None,
) -> SafetyCheck:
    if command.action_type not in set(ActionType):
        return _refuse(f"unknown action type {command.action_type}")

    target = command.target
    if command.action_type == ActionType.kill_process:
        check = is_protected_process(target.image, target.pid, self_pid, process_table)
        if not check.allowed:
            return check
        if target.process_guid and process_table is not None and target.pid is not None:
            known = process_table.lookup(target.pid, target.image)
            if known and known != target.process_guid:
                return _refuse("process guid no longer matches the target pid")
        return SafetyCheck(allowed=True)

    if command.action_type == ActionType.block_connection:
        if not target.ip:
            return _refuse("block_connection requires an ip")
        try:
            ip = ipaddress.ip_address(target.ip)
        except ValueError:
            return _refuse("invalid IP address")
        if ip.is_loopback:
            return _refuse("refusing to block loopback")
        if ip.is_unspecified:
            return _refuse("refusing to block 0.0.0.0")
        if target.port is not None and not (1 <= target.port <= 65535):
            return _refuse("invalid port")
        if protected_ips and target.ip in protected_ips:
            return _refuse("refusing to block a gateway/DNS address")
        if server_ip and target.ip == server_ip:
            if target.port is None or target.port == 8000:
                return _refuse("refusing to block the SENTINEL server")
        return SafetyCheck(allowed=True)

    if command.action_type == ActionType.quarantine_file:
        if not target.path:
            return _refuse("quarantine_file requires a path")
        if is_protected_file_path(target.path):
            return _refuse("refusing to quarantine a protected path")
        return SafetyCheck(allowed=True)

    if command.action_type == ActionType.remove_persistence:
        if not is_run_key(target.registry_key):
            return _refuse("registry key is not a Run/RunOnce key")
        if not target.value_name:
            return _refuse("remove_persistence requires a value name")
        return SafetyCheck(allowed=True)

    return _refuse("unsupported action")


def is_run_key(registry_key: str | None) -> bool:
    if not registry_key:
        return False
    key = norm(registry_key)
    has_hive = key.startswith("hkcu\\") or key.startswith("hklm\\") or key.startswith(
        "hkey_current_user\\"
    ) or key.startswith("hkey_local_machine\\")
    if not has_hive:
        return False
    return (
        "\\software\\microsoft\\windows\\currentversion\\run" in key
        or "\\software\\wow6432node\\microsoft\\windows\\currentversion\\run" in key
    )

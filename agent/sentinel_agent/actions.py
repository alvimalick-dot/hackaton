"""Execute the four response actions and their undo (docs 7.8).

Every shell call passes a list (never ``shell=True``); paths and IPs are
validated by :mod:`safety` before this module is reached.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
from datetime import UTC, datetime

import psutil
from sentinel_shared.enums import ActionType, CommandKind
from sentinel_shared.models import Command, CommandResult

from .config import Config
from .paths import is_protected_file_path

try:  # winreg only exists on Windows
    import winreg  # type: ignore
except ImportError:  # pragma: no cover - non-Windows test hosts
    winreg = None  # type: ignore

logger = logging.getLogger(__name__)


def run(command: Command, config: Config) -> CommandResult:
    if config.dry_run:
        logger.info("DRY_RUN %s %s -> %s", command.kind, command.action_type, command.target)
        return _result(command, True, f"dry run: would {command.kind} {command.action_type}")
    try:
        if command.kind == CommandKind.undo:
            return _undo(command)
        return _execute(command, config)
    except Exception as exc:  # noqa: BLE001 - never crash the command loop
        logger.exception("action failed: %s", exc)
        return _result(command, False, f"action failed: {exc}")


def _result(
    command: Command, success: bool, message: str, undo_data: dict | None = None
) -> CommandResult:
    return CommandResult(
        command_id=command.command_id,
        success=success,
        message=message,
        undo_data=undo_data,
        executed_at=datetime.now(UTC),
    )


# --------------------------------------------------------------------------- #
# Execute
# --------------------------------------------------------------------------- #
def _execute(command: Command, config: Config) -> CommandResult:
    if command.action_type == ActionType.kill_process:
        return _kill_process(command)
    if command.action_type == ActionType.block_connection:
        return _block_connection(command)
    if command.action_type == ActionType.quarantine_file:
        return _quarantine_file(command, config)
    if command.action_type == ActionType.remove_persistence:
        return _remove_persistence(command)
    return _result(command, False, f"unsupported action {command.action_type}")


def _kill_process(command: Command) -> CommandResult:
    target = command.target
    if target.pid is None:
        return _result(command, False, "kill_process requires a pid")
    try:
        proc = psutil.Process(target.pid)
    except psutil.NoSuchProcess:
        return _result(command, False, "process no longer exists")
    except psutil.AccessDenied:
        return _result(command, False, "access denied")

    if target.image:
        try:
            if proc.exe().lower() != target.image.lower():
                return _result(command, False, "pid no longer runs the expected image")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    killed: list[int] = []
    try:
        children = proc.children(recursive=True)
    except psutil.NoSuchProcess:
        children = []
    for child in children:
        try:
            child.kill()
            killed.append(child.pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    try:
        proc.kill()
        killed.append(proc.pid)
    except psutil.NoSuchProcess:
        pass
    except psutil.AccessDenied:
        return _result(command, False, "access denied killing process")

    return _result(command, True, f"killed {len(killed)} process(es): {killed}")


def _block_connection(command: Command) -> CommandResult:
    target = command.target
    if not target.ip:
        return _result(command, False, "block_connection requires an ip")
    rule_name = f"SENTINEL-{command.action_id}"
    args = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={rule_name}",
        "dir=out",
        "action=block",
        f"remoteip={target.ip}",
    ]
    if target.port is not None:
        args.extend(["protocol=TCP", f"remoteport={target.port}"])
    completed = subprocess.run(
        args, check=False, capture_output=True, text=True, timeout=15
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        return _result(command, False, f"netsh failed: {detail[:300]}")
    return _result(
        command, True, f"blocked {target.ip}:{target.port or '*'}", {"rule_name": rule_name}
    )


def _quarantine_file(command: Command, config: Config) -> CommandResult:
    target = command.target
    if not target.path:
        return _result(command, False, "quarantine_file requires a path")
    source = os.path.abspath(target.path)
    if is_protected_file_path(source):
        return _result(command, False, "refusing to quarantine a protected path")
    if not os.path.isfile(source):
        return _result(command, False, "file does not exist")

    digest = _sha256_file(source)
    if target.sha256 and digest != target.sha256.lower():
        return _result(command, False, "file hash changed since the report; refusing")

    dest_dir = os.path.join(config.quarantine_dir, command.action_id)
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, os.path.basename(source) + ".quarantined")
    try:
        shutil.move(source, dest)
    except PermissionError:
        return _result(command, False, "file in use, kill the process first")
    except OSError as exc:
        return _result(command, False, f"could not move file: {exc}")

    meta = {
        "action_id": command.action_id,
        "original_path": source,
        "quarantine_path": dest,
        "sha256": digest,
    }
    with open(os.path.join(dest_dir, "meta.json"), "w", encoding="utf-8") as handle:
        json.dump(meta, handle, indent=2)
    return _result(
        command,
        True,
        f"quarantined {source}",
        {"original_path": source, "quarantine_path": dest, "sha256": digest},
    )


def _remove_persistence(command: Command) -> CommandResult:
    target = command.target
    if winreg is None:
        return _result(command, False, "registry not supported on this platform")
    if not target.registry_key or not target.value_name:
        return _result(command, False, "remove_persistence requires key and value name")
    try:
        hive, subkey = _split_hive(target.registry_key)
    except ValueError as exc:
        return _result(command, False, str(exc))
    try:
        with winreg.OpenKey(
            hive, subkey, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE
        ) as key:
            data, value_type = winreg.QueryValueEx(key, target.value_name)
            winreg.DeleteValue(key, target.value_name)
    except FileNotFoundError:
        return _result(command, False, "registry value no longer exists")
    except OSError as exc:
        return _result(command, False, f"registry error: {exc}")

    return _result(
        command,
        True,
        f"removed Run value {target.value_name}",
        {
            "registry_key": target.registry_key,
            "value_name": target.value_name,
            "value_data": data if isinstance(data, str) else str(data),
            "value_type": int(value_type),
        },
    )


# --------------------------------------------------------------------------- #
# Undo
# --------------------------------------------------------------------------- #
def _undo(command: Command) -> CommandResult:
    data = command.undo_data or {}
    if command.action_type == ActionType.kill_process:
        return _result(command, False, "kill cannot be undone")
    if command.action_type == ActionType.block_connection:
        return _undo_block(command, data)
    if command.action_type == ActionType.quarantine_file:
        return _undo_quarantine(command, data)
    if command.action_type == ActionType.remove_persistence:
        return _undo_registry(command, data)
    return _result(command, False, f"cannot undo {command.action_type}")


def _undo_block(command: Command, data: dict) -> CommandResult:
    rule_name = data.get("rule_name")
    if not rule_name:
        return _result(command, False, "missing rule name for undo")
    completed = subprocess.run(
        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        return _result(command, False, f"netsh failed: {detail[:300]}")
    return _result(command, True, f"removed firewall rule {rule_name}")


def _undo_quarantine(command: Command, data: dict) -> CommandResult:
    original = data.get("original_path")
    quarantine = data.get("quarantine_path")
    expected_hash = data.get("sha256")
    if not original or not quarantine:
        return _result(command, False, "missing paths for undo")
    if not os.path.isfile(quarantine):
        return _result(command, False, "quarantined file is missing")
    if os.path.exists(original):
        return _result(command, False, "original path is occupied")
    if expected_hash and _sha256_file(quarantine) != expected_hash:
        return _result(command, False, "quarantined file hash mismatch")
    try:
        os.makedirs(os.path.dirname(original), exist_ok=True)
        shutil.move(quarantine, original)
    except OSError as exc:
        return _result(command, False, f"could not restore file: {exc}")
    return _result(command, True, f"restored {original}")


def _undo_registry(command: Command, data: dict) -> CommandResult:
    if winreg is None:
        return _result(command, False, "registry not supported on this platform")
    registry_key = data.get("registry_key")
    value_name = data.get("value_name")
    value_data = data.get("value_data")
    value_type = data.get("value_type", winreg.REG_SZ)
    if not registry_key or not value_name:
        return _result(command, False, "missing registry data for undo")
    try:
        hive, subkey = _split_hive(registry_key)
    except ValueError as exc:
        return _result(command, False, str(exc))
    try:
        with winreg.CreateKeyEx(hive, subkey, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, value_name, 0, int(value_type), value_data)
    except OSError as exc:
        return _result(command, False, f"registry error: {exc}")
    return _result(command, True, f"restored Run value {value_name}")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _split_hive(registry_key: str):
    if winreg is None:
        raise ValueError("registry not supported")
    upper = registry_key.upper()
    for prefix, hive in (
        ("HKEY_CURRENT_USER\\", winreg.HKEY_CURRENT_USER),
        ("HKCU\\", winreg.HKEY_CURRENT_USER),
        ("HKEY_LOCAL_MACHINE\\", winreg.HKEY_LOCAL_MACHINE),
        ("HKLM\\", winreg.HKEY_LOCAL_MACHINE),
    ):
        if upper.startswith(prefix):
            return hive, registry_key[len(prefix):]
    raise ValueError("unsupported registry hive")


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()

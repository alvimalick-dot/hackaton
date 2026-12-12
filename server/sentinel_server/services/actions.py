"""Approve / reject / undo, re-validation (6.6), commands, results, expiry (section 9.6)."""

import ipaddress
import logging
import ntpath
import re
import socket
from datetime import datetime, timedelta
from functools import lru_cache

from sentinel_shared.enums import (
    ActionStatus,
    ActionType,
    CommandKind,
    CommandStatus,
    EventType,
    IncidentStatus,
)
from sentinel_shared.ids import new_id
from sentinel_shared.models import (
    Action,
    ActionTarget,
    Command,
    CommandResult,
    NormalizedEvent,
    ProposedAction,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import convert
from ..config import Settings
from ..context import Unit
from ..errors import ApiError, conflict, not_found
from ..models_db import ActionRow, CommandRow, IncidentRow
from . import incidents

log = logging.getLogger(__name__)

SERVER_PORT = 8000
SHELLS = frozenset(
    {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
)
PROTECTED_PROCESSES = frozenset(
    {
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
    }
)
PROTECTED_ROOTS = (
    "c:\\windows\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
    "c:\\programdata\\sentinel\\",
)
_RUN_KEY = re.compile(
    r"^(hkcu|hklm|hku\\[^\\]+)\\software\\microsoft\\windows\\currentversion\\(run|runonce)$"
)
_HIVE_ALIASES = (
    ("hkey_current_user\\", "hkcu\\"),
    ("hkey_local_machine\\", "hklm\\"),
    ("hkey_users\\", "hku\\"),
)
_PENDING_ACTION = frozenset({ActionStatus.approved, ActionStatus.sent})
ACTION_ORDER = {
    ActionType.kill_process: 0,
    ActionType.block_connection: 1,
    ActionType.remove_persistence: 2,
    ActionType.quarantine_file: 3,
}


# --- server IP ---------------------------------------------------------------------


@lru_cache(maxsize=1)
def _detect_ip() -> str:
    """Primary LAN IP of this machine (UDP connect sends no packets)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def server_ip(settings: Settings) -> str:
    return settings.sentinel_server_ip or _detect_ip()


# --- validation (6.6) --------------------------------------------------------------


class InvalidAction(ValueError):
    pass


def _norm_path(path: str) -> str:
    return ntpath.normpath(path).lower()


def _norm_reg(key: str) -> str:
    k = key.strip().rstrip("\\").lower()
    for long, short in _HIVE_ALIASES:
        if k.startswith(long):
            k = short + k[len(long) :]
    return k


def _reg_suffix(key: str) -> str:
    """Hive-independent part (`software\\...`) so HKCU and HKU\\<sid> forms compare equal."""
    k = _norm_reg(key)
    idx = k.find("\\software\\")
    return k[idx:] if idx >= 0 else k


def is_protected_process(image: str) -> bool:
    name = ntpath.basename(image).lower()
    if name in PROTECTED_PROCESSES:
        return True
    return _norm_path(image).startswith("c:\\windows\\") and name not in SHELLS


def is_protected_path(path: str) -> bool:
    norm = _norm_path(path)
    return any(norm.startswith(root) or norm + "\\" == root for root in PROTECTED_ROOTS)


def validate(
    action_type: ActionType,
    target: ActionTarget,
    evidence: list[NormalizedEvent],
    server_addr: str,
) -> None:
    """Raise InvalidAction with a human-readable reason if the action breaks 6.6."""
    if action_type == ActionType.kill_process:
        if target.kind != "process" or not target.process_guid:
            raise InvalidAction("kill_process needs a process target with process_guid")
        procs = [e for e in evidence if e.process_guid == target.process_guid]
        if not procs:
            raise InvalidAction("process_guid does not appear in the incident evidence")
        image = target.image or next((e.image for e in procs if e.image), None)
        if not image:
            raise InvalidAction("process image unknown")
        if is_protected_process(image):
            raise InvalidAction(f"{ntpath.basename(image)} is a protected process")
        known = {e.image.lower() for e in procs if e.image}
        if target.image and known and target.image.lower() not in known:
            raise InvalidAction("target image does not match the evidence for that process")
    elif action_type == ActionType.block_connection:
        if target.kind != "connection" or not target.ip:
            raise InvalidAction("block_connection needs a connection target with ip")
        try:
            ip = ipaddress.ip_address(target.ip)
        except ValueError as exc:
            raise InvalidAction("ip is not a valid IP address") from exc
        if ip.is_loopback or ip.is_unspecified:
            raise InvalidAction("loopback / unspecified addresses cannot be blocked")
        if str(ip) == server_addr and (target.port is None or target.port == SERVER_PORT):
            raise InvalidAction("blocking the SENTINEL server would cut off the agent")
        seen = {
            e.dst_ip for e in evidence if e.event_type == EventType.network_connect and e.dst_ip
        }
        if str(ip) not in seen and target.ip not in seen:
            raise InvalidAction("ip does not appear in a network_connect event of the incident")
    elif action_type == ActionType.quarantine_file:
        if target.kind != "file" or not target.path:
            raise InvalidAction("quarantine_file needs a file target with path")
        if is_protected_path(target.path):
            raise InvalidAction("path is under a protected folder")
        wanted = _norm_path(target.path)
        paths = {_norm_path(p) for e in evidence for p in (e.image, e.target_path) if p}
        if wanted not in paths:
            raise InvalidAction("path does not appear in the incident evidence")
    elif action_type == ActionType.remove_persistence:
        if target.kind != "registry" or not target.registry_key or target.value_name is None:
            raise InvalidAction("remove_persistence needs registry_key and value_name")
        if not _RUN_KEY.match(_norm_reg(target.registry_key)):
            raise InvalidAction("registry_key is not a Run/RunOnce key")
        key = _reg_suffix(target.registry_key)
        full = f"{key}\\{target.value_name.lower()}"
        hits = [
            e
            for e in evidence
            if e.event_type == EventType.registry_set
            and e.target_path
            and _reg_suffix(e.target_path) in (key, full)
        ]
        if not hits:
            raise InvalidAction(
                "registry key does not appear in a registry_set event of the incident"
            )
    else:  # pragma: no cover - enum is closed
        raise InvalidAction("unknown action type")


# --- creation from reports ---------------------------------------------------------


def create_from_report(
    session: Session, inc: IncidentRow, proposed: list[ProposedAction], now: datetime
) -> list[Action]:
    """New proposals supersede any still-undecided ones from an earlier investigation."""
    for old in session.scalars(
        select(ActionRow).where(
            ActionRow.incident_id == inc.incident_id,
            ActionRow.status == ActionStatus.proposed.value,
        )
    ).all():
        old.status = ActionStatus.rejected.value
        old.decided_at = now
        old.decided_by = "system"
        old.result_message = "superseded by a newer investigation"
    out: list[Action] = []
    for p in sorted(proposed, key=lambda a: ACTION_ORDER.get(a.action_type, 9)):
        row = ActionRow(
            action_id=new_id("act"),
            incident_id=inc.incident_id,
            host_id=inc.host_id,
            action_type=p.action_type.value,
            target=p.target.model_dump(mode="json"),
            reason=p.reason,
            risk=p.risk,
            reversible=p.reversible,
            evidence_event_ids=p.evidence_event_ids,
            status=ActionStatus.proposed.value,
            created_at=now,
            decided_at=None,
            decided_by=None,
            executed_at=None,
            result_message=None,
            undo_data=None,
        )
        session.add(row)
        out.append(convert.action(row))
    session.flush()
    return out


# --- lifecycle ---------------------------------------------------------------------


def get_row(session: Session, action_id: str) -> ActionRow:
    row = session.get(ActionRow, action_id)
    if row is None:
        raise not_found("Action")
    return row


def list_for_incident(session: Session, incident_id: str) -> list[Action]:
    rows = session.scalars(
        select(ActionRow).where(ActionRow.incident_id == incident_id).order_by(ActionRow.created_at)
    ).all()
    return sorted(
        (convert.action(r) for r in rows),
        key=lambda a: (a.created_at, ACTION_ORDER.get(a.action_type, 9)),
    )


def _new_command(row: ActionRow, kind: CommandKind, now: datetime, ttl_s: float) -> CommandRow:
    return CommandRow(
        command_id=new_id("cmd"),
        host_id=row.host_id,
        action_id=row.action_id,
        kind=kind.value,
        action_type=row.action_type,
        target=row.target,
        undo_data=row.undo_data if kind == CommandKind.undo else None,
        created_at=now,
        expires_at=now + timedelta(seconds=ttl_s),
        status=CommandStatus.pending.value,
    )


def approve(
    unit: Unit, settings: Settings, action_id: str, decided_by: str, now: datetime
) -> Action:
    session = unit.session
    row = get_row(session, action_id)
    if row.status != ActionStatus.proposed.value:
        raise conflict(f"Action is {row.status}, only proposed actions can be approved")
    inc = incidents.get_row(session, row.incident_id)
    if not incidents.is_open(inc):
        raise conflict(f"Incident is {inc.status}")
    scope = incidents.compute_scope(session, inc)
    try:
        validate(
            ActionType(row.action_type),
            ActionTarget.model_validate(row.target),
            scope.events,
            server_ip(settings),
        )
    except InvalidAction as exc:
        log.warning("approve refused for %s: %s", action_id, exc)
        raise ApiError(422, "invalid_action", str(exc), {"action_id": action_id}) from exc
    session.add(_new_command(row, CommandKind.execute, now, settings.command_ttl_s))
    row.status = ActionStatus.approved.value
    row.decided_at = now
    row.decided_by = decided_by
    model = convert.action(row)
    unit.publish("action.updated", model)
    log.info("action %s approved by %s", action_id, decided_by)
    return model


def reject(unit: Unit, action_id: str, decided_by: str, note: str | None, now: datetime) -> Action:
    row = get_row(unit.session, action_id)
    if row.status != ActionStatus.proposed.value:
        raise conflict(f"Action is {row.status}, only proposed actions can be rejected")
    row.status = ActionStatus.rejected.value
    row.decided_at = now
    row.decided_by = decided_by
    row.result_message = note
    model = convert.action(row)
    unit.publish("action.updated", model)
    _reevaluate_incident(unit, row.incident_id, now)
    return model


def undo(unit: Unit, settings: Settings, action_id: str, decided_by: str, now: datetime) -> Action:
    row = get_row(unit.session, action_id)
    if not row.reversible:
        raise conflict("Action is not reversible")
    if row.status != ActionStatus.succeeded.value:
        raise conflict(f"Action is {row.status}, only succeeded actions can be undone")
    unit.session.add(_new_command(row, CommandKind.undo, now, settings.command_ttl_s))
    row.status = ActionStatus.undo_requested.value
    row.decided_at = now
    row.decided_by = decided_by
    model = convert.action(row)
    unit.publish("action.updated", model)
    return model


def take_commands(unit: Unit, host_id: str, now: datetime) -> list[Command]:
    """Pending, unexpired commands for a host → delivered (action approved → sent)."""
    session = unit.session
    rows = session.scalars(
        select(CommandRow)
        .where(CommandRow.host_id == host_id, CommandRow.status == CommandStatus.pending.value)
        .order_by(CommandRow.created_at)
    ).all()
    out: list[Command] = []
    for cmd in rows:
        if cmd.expires_at <= now:
            continue
        cmd.status = CommandStatus.delivered.value
        action = session.get(ActionRow, cmd.action_id)
        if (
            action is not None
            and cmd.kind == CommandKind.execute.value
            and action.status == ActionStatus.approved.value
        ):
            action.status = ActionStatus.sent.value
            unit.publish("action.updated", convert.action(action))
        out.append(convert.command(cmd))
    return out


def has_pending_commands(session: Session, host_id: str, now: datetime) -> bool:
    return (
        session.scalar(
            select(CommandRow.command_id)
            .where(
                CommandRow.host_id == host_id,
                CommandRow.status == CommandStatus.pending.value,
                CommandRow.expires_at > now,
            )
            .limit(1)
        )
        is not None
    )


def record_result(
    unit: Unit, result: CommandResult, host_ids: set[str] | None, now: datetime
) -> None:
    session = unit.session
    cmd = session.get(CommandRow, result.command_id)
    if cmd is None:
        raise not_found("Command")
    if host_ids is not None and cmd.host_id not in host_ids:
        raise not_found("Command")
    if cmd.status in (CommandStatus.succeeded.value, CommandStatus.failed.value):
        raise conflict(f"Command result already recorded ({cmd.status})")
    if cmd.status == CommandStatus.expired.value:
        log.warning("late result for expired command %s; recording real outcome", cmd.command_id)
    cmd.status = (CommandStatus.succeeded if result.success else CommandStatus.failed).value
    action = session.get(ActionRow, cmd.action_id)
    if action is None:
        log.error("command %s references missing action %s", cmd.command_id, cmd.action_id)
        return
    action.result_message = result.message
    if cmd.kind == CommandKind.execute.value:
        action.status = (ActionStatus.succeeded if result.success else ActionStatus.failed).value
        action.executed_at = result.executed_at
        if result.success:
            action.undo_data = result.undo_data
    else:
        action.status = (ActionStatus.undone if result.success else ActionStatus.undo_failed).value
    log.info("command %s (%s) result success=%s", cmd.command_id, cmd.kind, result.success)
    unit.publish("action.updated", convert.action(action))
    _reevaluate_incident(unit, action.incident_id, now)


def _reevaluate_incident(unit: Unit, incident_id: str, now: datetime) -> None:
    """awaiting_approval → contained when ≥1 action succeeded and none are in flight."""
    session = unit.session
    inc = session.get(IncidentRow, incident_id)
    if inc is None or inc.status != IncidentStatus.awaiting_approval.value:
        return
    statuses = {
        ActionStatus(s)
        for s in session.scalars(
            select(ActionRow.status).where(ActionRow.incident_id == incident_id)
        ).all()
    }
    if ActionStatus.succeeded in statuses and not (statuses & _PENDING_ACTION):
        inc.status = IncidentStatus.contained.value
        inc.updated_at = now
        unit.publish("incident.updated", incidents.to_model(session, inc))
        log.info("incident %s contained", inc.number)


def expire_commands(unit: Unit, now: datetime) -> int:
    session = unit.session
    rows = session.scalars(
        select(CommandRow).where(
            CommandRow.status.in_([CommandStatus.pending.value, CommandStatus.delivered.value]),
            CommandRow.expires_at <= now,
        )
    ).all()
    for cmd in rows:
        cmd.status = CommandStatus.expired.value
        action = session.get(ActionRow, cmd.action_id)
        if action is None:
            continue
        action.status = (
            ActionStatus.failed
            if cmd.kind == CommandKind.execute.value
            else ActionStatus.undo_failed
        ).value
        action.result_message = "agent did not respond"
        unit.publish("action.updated", convert.action(action))
        log.warning("command %s expired", cmd.command_id)
    return len(rows)


def pending_count(session: Session) -> int:
    return len(
        session.scalars(
            select(ActionRow.action_id).where(ActionRow.status == ActionStatus.proposed.value)
        ).all()
    )

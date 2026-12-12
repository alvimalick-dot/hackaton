from datetime import UTC, datetime, timedelta

import pytest
from sentinel_shared.enums import ActionType, CommandKind, CommandStatus
from sentinel_shared.ids import new_id
from sentinel_shared.models import ActionTarget, Command

from sentinel_agent.safety import check_command, is_protected_process, is_run_key

POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
SERVER_IP = "192.168.43.50"


def make_command(
    action_type: ActionType,
    target: ActionTarget,
    *,
    kind: CommandKind = CommandKind.execute,
) -> Command:
    now = datetime.now(UTC)
    return Command.model_construct(
        command_id=new_id("cmd"),
        host_id="host_test",
        action_id=new_id("act"),
        kind=kind,
        action_type=action_type,
        target=target,
        undo_data=None,
        created_at=now,
        expires_at=now + timedelta(minutes=5),
        status=CommandStatus.pending,
    )


def check(action_type: ActionType, target: ActionTarget, *, self_pid: int | None = 999):
    return check_command(
        make_command(action_type, target),
        server_ip=SERVER_IP,
        self_pid=self_pid,
    )


@pytest.mark.parametrize(
    "image",
    [
        "C:\\Windows\\System32\\lsass.exe",
        "C:\\Windows\\System32\\csrss.exe",
        "C:\\Windows\\System32\\svchost.exe",
        "C:\\Windows\\explorer.exe",
    ],
)
def test_protected_processes_are_refused(image: str) -> None:
    assert not is_protected_process(image).allowed


def test_windows_binary_outside_shells_is_refused() -> None:
    check_result = is_protected_process("C:\\Windows\\System32\\notepad.exe")
    assert not check_result.allowed


def test_shell_and_downloaded_programs_can_be_killed() -> None:
    assert is_protected_process(POWERSHELL).allowed
    assert is_protected_process("C:\\Users\\sara\\Downloads\\review.pdf.exe").allowed


def test_agent_cannot_target_itself() -> None:
    result = check(ActionType.kill_process, ActionTarget(kind="process", pid=999, image=POWERSHELL))
    assert not result.allowed


def test_block_connection_guardrails() -> None:
    assert not check(
        ActionType.block_connection, ActionTarget(kind="connection", ip="127.0.0.1")
    ).allowed
    assert not check(
        ActionType.block_connection, ActionTarget(kind="connection", ip="0.0.0.0")
    ).allowed
    assert not check(
        ActionType.block_connection, ActionTarget(kind="connection", ip="not-an-ip")
    ).allowed
    out_of_range = ActionTarget.model_construct(
        kind="connection", ip="203.0.113.45", port=70000
    )
    assert not check(ActionType.block_connection, out_of_range).allowed


def test_block_server_ip_is_port_scoped() -> None:
    assert not check(
        ActionType.block_connection, ActionTarget(kind="connection", ip=SERVER_IP)
    ).allowed
    assert not check(
        ActionType.block_connection, ActionTarget(kind="connection", ip=SERVER_IP, port=8000)
    ).allowed
    assert check(
        ActionType.block_connection, ActionTarget(kind="connection", ip=SERVER_IP, port=9000)
    ).allowed


def test_block_external_connection_allowed() -> None:
    assert check(
        ActionType.block_connection,
        ActionTarget(kind="connection", ip="203.0.113.45", port=443),
    ).allowed


def test_quarantine_protected_paths_refused() -> None:
    assert not check(
        ActionType.quarantine_file,
        ActionTarget(kind="file", path="C:\\Windows\\System32\\drivers\\etc\\hosts"),
    ).allowed
    assert check(
        ActionType.quarantine_file,
        ActionTarget(kind="file", path="C:\\Users\\sara\\Downloads\\review.pdf.exe"),
    ).allowed


def test_remove_persistence_only_run_keys() -> None:
    good = ActionTarget(
        kind="registry",
        registry_key="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        value_name="Updater",
    )
    bad_key = ActionTarget(
        kind="registry",
        registry_key="HKLM\\Software\\Contoso\\App",
        value_name="Updater",
    )
    missing_value = ActionTarget.model_construct(
        kind="registry",
        registry_key="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        value_name=None,
    )

    assert check(ActionType.remove_persistence, good).allowed
    assert not check(ActionType.remove_persistence, bad_key).allowed
    assert not check(ActionType.remove_persistence, missing_value).allowed


def test_is_run_key_variants() -> None:
    assert is_run_key("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce")
    assert is_run_key(
        "HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"
    )
    assert not is_run_key("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies")
    assert not is_run_key("Software\\Microsoft\\Windows\\CurrentVersion\\Run")

import pytest
from sentinel_shared.models import ActionTarget, NormalizedEvent

from sentinel_server.services.actions import InvalidAction, validate
from tests.conftest import fixture_data

EVENTS = [NormalizedEvent.model_validate(e) for e in fixture_data()["events"]]
RUN = "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SentinelSim"
REG_EVENT = NormalizedEvent.model_validate(
    dict(
        fixture_data()["events"][0],
        event_id="evt_reg",
        record_id=1,
        source_event_id=13,
        event_type="registry_set",
        target_path=RUN,
        registry_value="C:\\x.exe",
    )
)
SERVER_EVENT = EVENTS[-1].model_copy(update={"dst_ip": "10.9.9.9"})
PS = "{5a1b2c3d-1111-6789-0000-000000000003}"
CHROME = "{5a1b2c3d-1111-6789-0000-000000000004}"
RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"


def ok(action_type: str, target: dict, events=EVENTS) -> None:
    validate(action_type, ActionTarget(**target), events, "10.9.9.9")


def bad(action_type: str, target: dict, events=EVENTS) -> None:
    with pytest.raises(InvalidAction):
        ok(action_type, target, events)


def test_kill_rules() -> None:
    ps_image = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    ok("kill_process", {"kind": "process", "process_guid": PS, "image": ps_image})
    bad("kill_process", {"kind": "process", "process_guid": CHROME, "image": "C:\\x\\lsass.exe"})


def test_block_rules() -> None:
    ok("block_connection", {"kind": "connection", "ip": "192.168.43.50", "port": 9000})
    bad("block_connection", {"kind": "connection", "ip": "0.0.0.0"})
    with_server = EVENTS + [SERVER_EVENT]
    ok("block_connection", {"kind": "connection", "ip": "10.9.9.9", "port": 9000}, with_server)
    bad("block_connection", {"kind": "connection", "ip": "10.9.9.9", "port": 8000}, with_server)


def test_quarantine_rules() -> None:
    ok(
        "quarantine_file",
        {"kind": "file", "path": "c:\\users\\SARA\\downloads\\invoice_2026_0412.pdf.exe"},
    )
    chrome = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
    bad("quarantine_file", {"kind": "file", "path": chrome})
    bad("quarantine_file", {"kind": "file", "path": "C:\\ProgramData\\Sentinel\\agent.exe"})


def test_persistence_rules() -> None:
    events = EVENTS + [REG_EVENT]
    target = {"kind": "registry", "registry_key": RUN_KEY, "value_name": "SentinelSim"}
    ok("remove_persistence", target, events)
    bad("remove_persistence", target)  # no registry_set evidence
    services = "HKLM\\SYSTEM\\CurrentControlSet\\Services"
    bad(
        "remove_persistence",
        {"kind": "registry", "registry_key": services, "value_name": "x"},
        events,
    )

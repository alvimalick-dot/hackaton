from sentinel_shared.enums import EventSource, EventType
from xmlfactory import make_event

from sentinel_agent.normalizer import extract_sha256, parse
from sentinel_agent.process_table import ProcessTable

HOST = "host_test"
SHA = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def test_parse_sysmon_process_start() -> None:
    xml = make_event(
        1,
        {
            "UtcTime": "2026-12-13 10:00:00.123",
            "ProcessGuid": "{11111111-1111-1111-1111-111111111111}",
            "ProcessId": "4412",
            "Image": POWERSHELL,
            "CommandLine": "powershell.exe -enc SQBFAFgA",
            "User": "LAB\\sara",
            "IntegrityLevel": "Medium",
            "ParentProcessGuid": "{22222222-2222-2222-2222-222222222222}",
            "ParentProcessId": "1024",
            "ParentImage": "C:\\Windows\\explorer.exe",
            "ParentCommandLine": "explorer.exe",
            "Hashes": f"MD5=abc,SHA256={SHA}",
        },
    )
    event = parse(xml, HOST, channel="sysmon")

    assert event is not None
    assert event.event_type == EventType.process_start
    assert event.source == EventSource.sysmon
    assert event.pid == 4412
    assert event.sha256 == SHA.lower()
    assert event.parent_pid == 1024
    assert event.parent_image == "C:\\Windows\\explorer.exe"
    assert event.ts.isoformat() == "2026-12-13T10:00:00.123000+00:00"


def test_parse_network_inbound_is_skipped() -> None:
    xml = make_event(
        3,
        {"Initiated": "false", "DestinationIp": "192.168.43.50", "DestinationPort": "8000"},
    )
    assert parse(xml, HOST, channel="sysmon") is None


def test_parse_network_outbound_fields() -> None:
    xml = make_event(
        3,
        {
            "UtcTime": "2026-12-13 10:00:00.400",
            "ProcessGuid": "{33333333-3333-3333-3333-333333333333}",
            "ProcessId": "4412",
            "Image": POWERSHELL,
            "User": "LAB\\sara",
            "Protocol": "tcp",
            "Initiated": "true",
            "DestinationIp": "203.0.113.45",
            "DestinationPort": "443",
            "DestinationHostname": "drop.example.invalid",
        },
    )
    event = parse(xml, HOST, channel="sysmon")

    assert event is not None
    assert event.event_type == EventType.network_connect
    assert event.dst_ip == "203.0.113.45"
    assert event.dst_port == 443
    assert event.protocol == "tcp"
    assert event.dst_hostname == "drop.example.invalid"


def test_parse_file_create_and_delete() -> None:
    created = parse(
        make_event(11, {"TargetFilename": "C:\\SentinelLab\\documents\\a.txt"}),
        HOST,
        channel="sysmon",
    )
    deleted = parse(
        make_event(26, {"TargetFilename": "C:\\SentinelLab\\documents\\a.txt"}),
        HOST,
        channel="sysmon",
    )

    assert created is not None and created.event_type == EventType.file_create
    assert created.target_path == "C:\\SentinelLab\\documents\\a.txt"
    assert deleted is not None and deleted.event_type == EventType.file_delete


def test_parse_registry_set() -> None:
    event = parse(
        make_event(
            13,
            {
                "TargetObject": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
                "Details": "C:\\Users\\sara\\Downloads\\review.pdf.exe",
            },
        ),
        HOST,
        channel="sysmon",
    )

    assert event is not None
    assert event.event_type == EventType.registry_set
    assert event.registry_value == "C:\\Users\\sara\\Downloads\\review.pdf.exe"


def test_parse_dns_query() -> None:
    event = parse(
        make_event(22, {"QueryName": "drop.example.invalid", "QueryResults": "203.0.113.45"}),
        HOST,
        channel="sysmon",
    )

    assert event is not None
    assert event.event_type == EventType.dns_query
    assert event.dns_query == "drop.example.invalid"
    assert event.dns_results == "203.0.113.45"


def test_parse_security_4663_resolves_process_guid() -> None:
    table = ProcessTable()
    start = parse(
        make_event(
            1,
            {
                "ProcessGuid": "{44444444-4444-4444-4444-444444444444}",
                "ProcessId": "6700",
                "Image": "C:\\Windows\\System32\\notepad.exe",
            },
        ),
        HOST,
        channel="sysmon",
    )
    assert start is not None
    table.update_from_event(start)

    xml = make_event(
        4663,
        {
            "SubjectDomainName": "LAB",
            "SubjectUserName": "sara",
            "ObjectName": "C:\\SentinelLab\\canary\\passwords.txt",
            "ProcessName": "C:\\Windows\\System32\\notepad.exe",
            "ProcessId": "0x1a2c",
        },
        record_id=900,
        provider="Microsoft-Windows-Security-Auditing",
        channel="Security",
    )
    event = parse(xml, HOST, channel="security", process_table=table)

    assert event is not None
    assert event.source == EventSource.security
    assert event.event_type == EventType.file_access
    assert event.pid == 6700
    assert event.process_guid == "{44444444-4444-4444-4444-444444444444}"
    assert event.user == "LAB\\sara"
    assert event.target_path == "C:\\SentinelLab\\canary\\passwords.txt"


def test_parse_security_drops_directory_and_self_images() -> None:
    directory = make_event(
        4663,
        {
            "ObjectName": "C:\\SentinelLab\\canary\\",
            "ProcessName": "C:\\Windows\\System32\\notepad.exe",
        },
        provider="Microsoft-Windows-Security-Auditing",
        channel="Security",
    )
    own = make_event(
        4663,
        {"ObjectName": "C:\\SentinelLab\\canary\\passwords.txt", "ProcessName": POWERSHELL},
        provider="Microsoft-Windows-Security-Auditing",
        channel="Security",
    )

    assert parse(directory, HOST, channel="security") is None
    assert parse(own, HOST, channel="security", self_images={"powershell.exe"}) is None


def test_extract_sha256() -> None:
    assert extract_sha256(f"MD5=abc,SHA256={SHA}") == SHA.lower()
    assert extract_sha256("IMPHASH=deadbeef") is None
    assert extract_sha256(None) is None

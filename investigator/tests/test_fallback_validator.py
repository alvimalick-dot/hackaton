"""M2 rules-only actions and validator rules (contracts 6.6)."""

from __future__ import annotations

import json

from fakes import FIXTURE, NET, PS_GUID, PS_IMAGE, target

from sentinel_investigator.__main__ import main
from sentinel_investigator.fallback import rules_only_report
from sentinel_investigator.fixture_store import FixtureStore
from sentinel_investigator.validator import check_action, validate_report

INV_GUID = "{5a1b2c3d-1111-6789-0000-000000000002}"
INV_IMAGE = r"C:\Users\sara\Downloads\Invoice_2026_0412.pdf.exe"


def _events():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))["events"]


def test_rules_only_report_proposes_the_8_8_actions() -> None:
    store = FixtureStore(FIXTURE)
    report = validate_report(rules_only_report("inc_fixture", store), "inc_fixture", store)
    assert report["verdict"] == "malicious" and report["confidence"] == 0.6
    acts = {a["action_type"]: a for a in report["recommended_actions"]}
    assert list(acts) == ["kill_process", "block_connection", "quarantine_file"]
    assert acts["kill_process"]["target"]["process_guid"] == INV_GUID  # topmost suspicious
    assert acts["kill_process"]["reversible"] is False
    assert acts["block_connection"]["target"]["ip"] == "192.168.43.50"
    assert acts["block_connection"]["target"]["port"] == 9000
    assert acts["quarantine_file"]["target"]["path"] == INV_IMAGE
    assert report["validation_notes"] == []
    assert "Sara-Finance-PC" in report["executive_summary"]
    assert any("passwords.txt" in g for g in report["user_guidance"])
    assert {"accounts", "registry"} <= set(report["affected_assets"])
    assert report["affected_assets"]["accounts"] == ["FINCORP\\sara"]


def test_rules_only_persistence_action(tmp_path) -> None:
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    run = r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\SentinelSimUpdater"
    data["events"].append(dict(data["events"][3], event_id="evt_reg", record_id=999,
                               source_event_id=13, event_type="registry_set", target_path=run,
                               registry_value="C:\\x.exe", tags=["R-006"]))
    data["alerts"].append(dict(data["alerts"][0], alert_id="alr_r6", rule_id="R-006",
                               severity="high", trigger_event_ids=["evt_reg"]))
    path = tmp_path / "f.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    store = FixtureStore(path)
    report = validate_report(rules_only_report("inc_fixture", store), "inc_fixture", store)
    persist = [a for a in report["recommended_actions"] if a["action_type"] == "remove_persistence"]
    assert persist and persist[0]["target"]["value_name"] == "SentinelSimUpdater"
    assert [a["action_type"] for a in report["recommended_actions"]] == [
        "kill_process", "block_connection", "remove_persistence", "quarantine_file"]


def test_validator_action_rules() -> None:
    ev = _events()
    ok = lambda t, tgt: check_action({"action_type": t, "target": tgt}, ev, "10.9.9.9")  # noqa: E731
    assert ok("kill_process", target("process", process_guid=PS_GUID, image=PS_IMAGE)) is None
    assert ok("kill_process", target("process", process_guid="{5a1b2c3d-1111-6789-0000-"
                                     "000000000004}", image=r"C:\Windows\System32\lsass.exe"))
    assert ok("kill_process", target("process", process_guid="{nope}", image="x.exe"))
    assert ok("block_connection", target("connection", ip="192.168.43.50", port=9000)) is None
    assert ok("block_connection", target("connection", ip="127.0.0.1"))
    assert ok("block_connection", target("connection", ip="0.0.0.0"))
    assert ok("block_connection", target("connection", ip="10.9.9.9"))
    assert ok("quarantine_file", target("file", path=INV_IMAGE.lower())) is None
    assert ok("quarantine_file", target("file", path=r"C:\Windows\System32\cmd.exe"))
    assert ok("remove_persistence", target("registry", value_name="x",
                                           registry_key=r"HKLM\SYSTEM\CurrentControlSet"))


def test_validator_drops_bad_citations_and_allowlisted() -> None:
    store = FixtureStore(FIXTURE)
    store.get_allowlist = lambda: [{"allow_kind": "ip", "allow_value": "192.168.43.50"}]
    draft = {"verdict": "malicious", "confidence": 1.7,
             "findings": [{"finding_id": "f", "claim": "c", "type": "confirmed",
                           "evidence_event_ids": ["evt_fake"], "mitre": []}],
             "timeline": [{"ts": "x", "event_id": "evt_fake", "description": "d"}],
             "recommended_actions": [{"action_type": "block_connection",
                                      "target": target("connection", ip="192.168.43.50"),
                                      "reason": "r", "risk": "r", "reversible": True,
                                      "evidence_event_ids": [NET]}]}
    out = validate_report(draft, "inc_fixture", store)
    assert out["findings"] == [] and out["timeline"] == [] and out["recommended_actions"] == []
    assert out["confidence"] == 1.0 and out["verdict"] == "inconclusive"
    assert any("allowlisted" in n for n in out["validation_notes"])


def test_cli_no_llm(capsys) -> None:
    assert main(["--fixture", str(FIXTURE), "--no-llm"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["mode"] == "rules_only" and len(out["recommended_actions"]) == 3

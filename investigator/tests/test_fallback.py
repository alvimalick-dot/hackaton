from __future__ import annotations

from test_tools import _fixture

from sentinel_investigator.fallback import rules_only_report
from sentinel_investigator.fixture_store import FixtureStore


def test_rules_only_report_has_contract_fields_and_valid_event_refs(tmp_path):
    store = FixtureStore(_fixture(tmp_path))
    report = rules_only_report("inc_test", store)
    assert report["mode"] == "rules_only"
    assert report["verdict"] == "suspicious"
    assert report["confidence"] == 0.4
    assert {"hosts", "processes", "files", "ips", "registry", "accounts"} == set(
        report["affected_assets"]
    )
    valid_ids = {event["event_id"] for event in store.events}
    assert all(set(row["evidence_event_ids"]) <= valid_ids for row in report["findings"])
    assert all(row["event_id"] in valid_ids for row in report["timeline"])


def test_fresh_creates_new_incident(make_client):
    c = make_client()
    r1 = c.post("/api/v1/dev/load-fixture?name=scenario_invoice&fresh=true").json()
    r2 = c.post("/api/v1/dev/load-fixture?name=scenario_invoice&fresh=true").json()
    assert r1["incident_ids"] and r2["incident_ids"]
    assert r1["incident_ids"] != r2["incident_ids"]


def test_ai_mode_toggle(make_client):
    c = make_client()
    r = c.get("/api/v1/dev/ai-mode").json()
    assert r["configured"] is False and r["enabled"] is False  # llm_provider=none in tests
    r = c.post("/api/v1/dev/ai-mode", json={"enabled": False}).json()
    assert r["enabled"] is False
    assert c.get("/api/v1/health").json()["llm_available"] is False

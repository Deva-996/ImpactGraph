from fastapi.testclient import TestClient

from impactgraph.api.main import app

c = TestClient(app)


def test_list_scenarios():
    r = c.get("/api/scenarios").json()
    assert [s["id"] for s in r][:4] == ["sc-student-device", "sc-faculty-credential", "sc-dependency-compromise", "sc-vendor-compromise"]
    assert len(r) == 9
    assert c.get("/api/scenarios/sc-student-device").json()["transition_rules"]
    assert c.get("/api/scenarios/nope").status_code == 404
    assert len(c.get("/api/controls").json()) == 30


def test_run_and_retrieve_simulation():
    body = {"scenario_id": "sc-vendor-compromise", "trials": 500, "seed": 3}
    r = c.post("/api/simulations/run", json=body)
    assert r.status_code == 200
    d = r.json()
    assert d["summary"]["trials"] == 500 and d["visualization"]["edges"] and d["nodes"] and "HYPOTHETICAL" in d["model_notice"]
    again = c.post("/api/simulations/run", json=body).json()
    assert again["simulation_id"] == d["simulation_id"] and again["nodes"] == d["nodes"]  # reproducible
    got = c.get(f"/api/simulations/{d['simulation_id']}")
    assert got.status_code == 200 and got.json()["summary"] == d["summary"]
    assert c.get("/api/simulations/doesnotexist").status_code == 404


def test_run_validation_errors():
    assert c.post("/api/simulations/run", json={"scenario_id": "sc-student-device", "trials": 10001}).status_code == 422
    assert c.post("/api/simulations/run", json={"scenario_id": "nope"}).status_code == 404
    assert c.post("/api/simulations/run", json={"scenario_id": "sc-student-device", "extra_controls": ["ghost"]}).status_code == 422
    assert c.post("/api/simulations/run", json={"scenario_id": "sc-student-device", "blocked_relationships": ["ghost"]}).status_code == 422


def test_max_trials_allowed():
    r = c.post("/api/simulations/run", json={"scenario_id": "sc-faculty-credential", "trials": 10000})
    assert r.status_code == 200 and r.json()["summary"]["trials"] == 10000


def test_compare_endpoint():
    r = c.post("/api/simulations/compare", json={"scenario_id": "sc-student-device", "trials": 500}).json()
    names = [v["name"] for v in r["variants"]]
    assert names == ["no_controls", "baseline", "baseline_plus_candidate_preventive"] and "results" not in r
    assert r["variants"][2]["delta_vs_reference"]["expected_impact_score"] < 0
    custom = c.post("/api/simulations/compare", json={"scenario_id": "sc-student-device", "trials": 300, "include_results": True,
                    "variants": {"a": {"control_set": "none"}, "b": {"control_set": "baseline", "extra_controls": ["ctl-seg-student-labs"]}}}).json()
    assert set(custom["results"]) == {"a", "b"}

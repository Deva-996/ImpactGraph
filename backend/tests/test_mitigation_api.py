"""Strategy comparison, paired reproducibility, and SBOM / mitigation API integration."""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from impactgraph.api.main import app
from impactgraph.sbom.store import data_dir
from impactgraph.simulation import ReactiveConfig, SimulationConfig, compare_strategies, get_scenario, rank_controls
from impactgraph.simulation.mitigation import STRATEGIES

SAMPLES = Path(__file__).resolve().parents[1] / "impactgraph" / "data" / "sboms"
c = TestClient(app)


@pytest.fixture(autouse=True)
def clean_store():
    for p in data_dir().glob("sbom-*.json"):
        p.unlink()
    yield
    for p in data_dir().glob("sbom-*.json"):
        p.unlink()


def sample(name):
    return json.loads((SAMPLES / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- strategies
@pytest.fixture(scope="module")
def cmp_result(bundle, dataset):
    sc = get_scenario(dataset, "sc-vendor-compromise")
    return compare_strategies(bundle.graph, sc, SimulationConfig(scenario_id=sc.id, trials=1000, seed=11))


def test_five_strategies_with_required_metrics(cmp_result):
    assert [s["strategy"] for s in cmp_result["strategies"]] == STRATEGIES == [
        "no_mitigation", "baseline_controls", "candidate_preventive", "reactive_containment", "combined"]
    for s in cmp_result["strategies"]:
        m = s["metrics"]
        for k in ("expected_compromised_components", "probability_reach_critical_asset", "expected_impact_score", "blast_radius_mean",
                  "detection_step_mean", "containment_effective_step_mean", "components_compromised_before_containment_mean"):
            assert k in m
        assert {"expected_services_potentially_affected", "probability_any_essential_service_affected"} <= set(s["service_availability"])
        assert "legitimate_paths_preserved_fraction" in s["essential_service_continuity"]
        assert "relative_risk_reduction_vs_no_mitigation" in s and s["description"]
    by = {s["strategy"]: s for s in cmp_result["strategies"]}
    assert by["no_mitigation"]["metrics"]["detection_step_mean"] is None  # no reactive layer
    assert by["reactive_containment"]["metrics"]["detection_step_mean"] == 2.0
    assert by["combined"]["metrics"]["containment_effective_step_mean"] == 4.0


def test_before_after_ordering_and_pairing(cmp_result):
    by = {s["strategy"]: s["metrics"] for s in cmp_result["strategies"]}
    imp = {k: v["expected_impact_score"] for k, v in by.items()}
    assert imp["no_mitigation"] >= imp["baseline_controls"] >= imp["candidate_preventive"] >= imp["combined"]
    assert imp["baseline_controls"] >= imp["reactive_containment"] >= imp["combined"]
    for s in cmp_result["strategies"]:  # paired (common random numbers): no strategy is ever worse in any trial than 'none'
        assert s["paired_vs_no_mitigation"]["trials_larger_blast"] == 0
    rr = {s["strategy"]: s["relative_risk_reduction_vs_no_mitigation"] for s in cmp_result["strategies"]}
    assert rr["no_mitigation"] == 0.0 and 0 < rr["baseline_controls"] <= rr["combined"] <= 1.0


def test_ranking_is_transparent_and_complete(cmp_result):
    rk = cmp_result["ranking"]
    assert [r["rank"] for r in rk] == list(range(1, len(rk) + 1))
    assert [r["residual_expected_impact"] for r in rk] == sorted(r["residual_expected_impact"] for r in rk)
    assert rk[0]["strategy"] == "combined" and rk[-1]["strategy"] == "no_mitigation"
    assert all({"implementation_cost_units", "operational_impact_index", "pareto_efficient"} <= set(r) for r in rk)
    assert not cmp_result["inadmissible_strategies"]
    assert cmp_result["ranking_method"] and any("HYPOTHETICAL" in a for a in cmp_result["assumptions"])
    assert "composite" not in json.dumps(cmp_result).lower().replace("no composite", "")  # no opaque score


def test_comparison_reproducible_with_paired_seeds(bundle, dataset):
    sc = get_scenario(dataset, "sc-dependency-compromise")
    cfg = SimulationConfig(scenario_id=sc.id, trials=400, seed=5)
    a = compare_strategies(bundle.graph, sc, cfg)
    b = compare_strategies(bundle.graph, sc, cfg)
    assert a["strategies"] == b["strategies"] and a["ranking"] == b["ranking"]
    d = compare_strategies(bundle.graph, sc, cfg.model_copy(update={"seed": 6}))
    assert d["strategies"] != a["strategies"]


def test_reactive_parameters_change_strategy_outcomes(bundle, dataset):
    sc = get_scenario(dataset, "sc-student-device")
    cfg = SimulationConfig(scenario_id=sc.id, trials=400, seed=2)
    fast = compare_strategies(bundle.graph, sc, cfg, ReactiveConfig(detection_delay=0, response_delay=0, isolation_delay=0))
    slow = compare_strategies(bundle.graph, sc, cfg, ReactiveConfig(detection_delay=6, response_delay=3, isolation_delay=2))
    f = {s["strategy"]: s["metrics"]["expected_compromised_components"] for s in fast["strategies"]}
    s_ = {s["strategy"]: s["metrics"]["expected_compromised_components"] for s in slow["strategies"]}
    assert f["reactive_containment"] <= s_["reactive_containment"] and f["baseline_controls"] == s_["baseline_controls"]


def test_campus_reactive_actions_preserve_continuity(bundle, dataset):
    sc = get_scenario(dataset, "sc-student-device")
    res = compare_strategies(bundle.graph, sc, SimulationConfig(scenario_id=sc.id, trials=300, seed=1))
    for s in res["strategies"]:
        cont = s["essential_service_continuity"]
        assert cont["admissible"] and cont["legitimate_paths_preserved_fraction"] == 1.0
    assert res["strategies"][3]["essential_service_continuity"]["relationships_cut"] > 0  # something is actually contained


def test_control_ranking_lists_single_controls(bundle, dataset):
    sc = get_scenario(dataset, "sc-vendor-compromise")
    r = rank_controls(bundle.graph, sc, SimulationConfig(scenario_id=sc.id, trials=200, seed=1))
    cats = {x["category"] for x in r}
    assert cats == {"preventive", "reactive"} and [x["impact_reduction"] for x in r] == sorted((x["impact_reduction"] for x in r), reverse=True)
    assert all(x["impact_reduction"] >= -1e-9 for x in r)  # paired seeds: adding a control cannot increase impact


# ---------------------------------------------------------------- SBOM API
def upload(doc, app_id="app-student-portal", filename="x.json"):
    return c.post("/api/sboms/upload", json={"bom": doc, "application_id": app_id, "filename": filename})


def test_sbom_upload_list_get_delete_roundtrip():
    r = upload(sample("sample_nodejs_student_portal.cdx.json"), filename="portal.cdx.json")
    assert r.status_code == 200
    d = r.json()
    s = d["summary"]
    for k in ("application", "total_components", "direct_dependencies", "transitive_dependencies", "vulnerability_findings",
              "new_nodes", "matched_components", "invalid_relationships", "unresolved_components", "warnings"):
        assert k in s
    assert (s["total_components"], s["direct_dependencies"], s["transitive_dependencies"], s["new_nodes"], s["matched_components"]) == (52, 3, 49, 50, 2)
    assert d["graph"]["nodes"] == 122 + 50 and not d["already_imported"]
    lst = c.get("/api/sboms").json()
    assert [x["sbom_id"] for x in lst] == [d["sbom_id"]] and lst[0]["spec_version"] == "1.5"
    got = c.get(f"/api/sboms/{d['sbom_id']}")
    assert got.status_code == 200 and got.json()["summary"]["total_components"] == 52
    # duplicate upload: no duplicate nodes
    again = upload(sample("sample_nodejs_student_portal.cdx.json")).json()
    assert again["already_imported"] and again["sbom_id"] == d["sbom_id"] and again["graph"]["nodes"] == 122 + 50 and len(c.get("/api/sboms").json()) == 1
    assert c.delete(f"/api/sboms/{d['sbom_id']}").status_code == 200
    assert c.get(f"/api/sboms/{d['sbom_id']}").status_code == 404 and c.delete(f"/api/sboms/{d['sbom_id']}").status_code == 404
    assert c.get("/api/scenarios").status_code == 200 and c.get("/api/controls").status_code == 200  # existing endpoints still served


def test_sbom_upload_invalid_inputs():
    r = upload({"bomFormat": "SPDX"})
    assert r.status_code == 422 and r.json()["detail"]["errors"]
    assert upload(sample("sample_python_exam_management.cdx.json"), app_id="ghost").status_code == 422
    assert upload(sample("sample_python_exam_management.cdx.json"), app_id="db-erp").status_code == 422
    assert c.post("/api/sboms/upload", json={"application_id": "app-website"}).status_code == 422  # missing bom
    assert c.post("/api/sboms/upload", json={"bom": "not-an-object"}).status_code == 422
    assert c.get("/api/sboms/nope").status_code == 404
    assert c.get("/api/sboms").json() == []  # nothing persisted by failed uploads


def test_imported_dependencies_visible_to_simulation_api():
    d = upload(sample("sample_nodejs_student_portal.cdx.json")).json()
    body = {"scenario_id": "sc-dependency-compromise", "trials": 500, "seed": 4, "control_set": "none",
            "entry_override": [{"node": "pkg-npm-qs-6-7-0", "initial_probability": 1.0}]}
    r = c.post("/api/simulations/run", json=body)
    assert r.status_code == 200
    p = {n["id"]: n["compromise_probability"] for n in r.json()["nodes"]}
    assert p["pkg-npm-qs-6-7-0"] == 1.0 and p["app-student-portal"] > 0
    c.delete(f"/api/sboms/{d['sbom_id']}")
    assert c.post("/api/simulations/run", json=body).status_code == 422  # package gone with the SBOM


# ---------------------------------------------------------------- simulation / mitigation API
def test_run_with_reactive_config_via_api():
    body = {"scenario_id": "sc-student-device", "trials": 400, "seed": 3,
            "reactive": {"detection_delay": 1, "response_delay": 1, "containment_effectiveness": 0.9}}
    r = c.post("/api/simulations/run", json=body)
    assert r.status_code == 200
    d = r.json()
    assert d["reactive"]["parameters"]["detection_delay"] == 1 and d["reactive"]["statistics"]["containment_effective_step"]["mean"] == 3.0
    assert d["availability"]["continuity"]["admissible"]
    assert c.post("/api/simulations/run", json=body).json()["nodes"] == d["nodes"]
    plain = c.post("/api/simulations/run", json={k: v for k, v in body.items() if k != "reactive"}).json()
    assert plain["reactive"] is None and plain["availability"]


@pytest.mark.parametrize("patch", [
    {"detection_delay": -1}, {"response_delay": 99}, {"containment_effectiveness": 1.5}, {"detection_probability": -0.1},
    {"controls": ["ctl-nope"]}, {"controls": ["ctl-mfa-staff"]}, {"trigger": {"type": "nonsense"}}, {"affected_nodes": ["ghost"]}])
def test_invalid_reactive_inputs_rejected(patch):
    if patch.get("controls") == ["ctl-mfa-staff"]:  # a real *preventive* control is not a containment action
        patch = {"controls": [next(x["id"] for x in c.get("/api/controls").json() if x["category"] == "preventive")]}
    r = c.post("/api/simulations/run", json={"scenario_id": "sc-student-device", "trials": 50, "reactive": patch})
    assert r.status_code == 422


def test_controls_endpoint_lists_all_with_costs():
    r = c.get("/api/controls").json()
    assert len(r) == 30 and all("implementation_cost" in x and "operational_impact" in x for x in r)
    acts = c.get("/api/reactive-actions").json()
    assert {"application_isolation"} <= {a["id"] for a in acts} and len(acts) == 7
    assert {a["kind"] for a in acts} == {"endpoint_isolation", "vendor_account_disable", "communication_block", "emergency_containment", "application_isolation"}


def test_compare_endpoint_five_strategies_and_errors():
    r = c.post("/api/mitigations/compare", json={"scenario_id": "sc-dependency-compromise", "trials": 300, "seed": 2})
    assert r.status_code == 200
    d = r.json()
    assert [s["strategy"] for s in d["strategies"]] == STRATEGIES and d["ranking"] and "control_ranking" not in d
    again = c.post("/api/mitigations/compare", json={"scenario_id": "sc-dependency-compromise", "trials": 300, "seed": 2}).json()
    assert again["strategies"] == d["strategies"]
    full = c.post("/api/mitigations/compare", json={"scenario_id": "sc-dependency-compromise", "trials": 200, "seed": 2, "rank_controls": True}).json()
    assert full["control_ranking"]
    assert c.post("/api/mitigations/compare", json={"scenario_id": "nope"}).status_code == 404
    assert c.post("/api/mitigations/compare", json={"scenario_id": "sc-student-device", "trials": 99999}).status_code == 422
    assert c.post("/api/mitigations/compare", json={"scenario_id": "sc-student-device", "trials": 100,
                                                    "preventive_controls": ["ctl-nope"]}).status_code == 422


def test_admissibility_endpoint_explains_rejections(bundle):
    g = bundle.graph
    assert c.post("/api/mitigations/admissibility", json={"relationships": []}).json()["admissible"]
    net = [k for _, _, k, d in g.edges(keys=True, data=True) if d["type"] == "network_connection"]
    r = c.post("/api/mitigations/admissibility", json={"relationships": net}).json()  # disconnect everything
    assert not r["admissible"] and r["violations"] and "Inadmissible" in r["explanation"]
    assert r["network_cut_fraction"] == 1.0 and r["paths_preserved"] < r["paths_total"]
    ess = next(k for _, _, k, d in g.edges(keys=True, data=True) if d["essential"] and d["type"] == "data_access")
    assert not c.post("/api/mitigations/admissibility", json={"relationships": [ess]}).json()["admissible"]
    assert c.post("/api/mitigations/admissibility", json={"relationships": ["ghost"]}).status_code == 422


# ---------------------------------------------------------------- read-only endpoints added for the frontend
def test_sample_listing_and_import():
    ls = c.get("/api/sboms/samples").json()
    assert {x["name"] for x in ls} == {"sample_nodejs_student_portal.cdx.json", "sample_python_exam_management.cdx.json"}
    r = c.post("/api/sboms/import-sample", json={"name": ls[0]["name"]})
    assert r.status_code == 200 and r.json()["summary"]["total_components"] in (15, 52)
    assert c.post("/api/sboms/import-sample", json={"name": "../../../etc/passwd"}).status_code == 404
    assert c.post("/api/sboms/import-sample", json={"name": "nope.cdx.json"}).status_code == 404


def test_simulation_listing_and_cors():
    c.post("/api/simulations/run", json={"scenario_id": "sc-faculty-credential", "trials": 100, "seed": 77})
    lst = c.get("/api/simulations").json()
    assert lst and lst[0]["scenario_id"] == "sc-faculty-credential" and lst[0]["trials"] == 100 and lst[0]["seed"] == 77
    h = c.options("/api/scenarios", headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"})
    assert h.headers.get("access-control-allow-origin") == "http://localhost:5173"


# ---------------------------------------------------------------- explicit demo reset (milestone 5)
def test_reset_requires_confirmation_and_restores_baseline():
    r = upload(sample("sample_nodejs_student_portal.cdx.json")).json()
    assert r["graph"]["nodes"] == 122 + 50
    assert c.delete("/api/sboms").status_code == 400 and len(c.get("/api/sboms").json()) == 1  # nothing deleted silently
    out = c.delete("/api/sboms?confirm=true").json()
    assert out["removed"] == [r["sbom_id"]] and out["graph"] == {"nodes": 122, "edges": 583}
    assert c.get("/api/sboms").json() == [] and c.delete("/api/sboms?confirm=true").json()["removed"] == []


def test_clear_simulations_requires_confirmation():
    c.post("/api/simulations/run", json={"scenario_id": "sc-student-device", "trials": 50})
    assert c.delete("/api/simulations").status_code == 400 and c.get("/api/simulations").json()
    assert c.delete("/api/simulations?confirm=true").json()["cleared"] >= 1 and c.get("/api/simulations").json() == []


def test_cors_allows_any_loopback_port_only():
    ok = c.options("/api/graph", headers={"Origin": "http://localhost:4180", "Access-Control-Request-Method": "GET"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:4180"
    bad = c.options("/api/graph", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "GET"})
    assert "access-control-allow-origin" not in bad.headers

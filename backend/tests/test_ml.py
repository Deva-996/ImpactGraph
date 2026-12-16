"""ML detection layer: telemetry, features, Isolation Forest, Random Forest, persistence, alerts, triggers, integration."""
import os

import numpy as np
import pytest
from fastapi.testclient import TestClient

from impactgraph.api.main import app
from impactgraph.api.state import _bundle
from impactgraph.ml import alerts as A
from impactgraph.ml import models as M
from impactgraph.ml.features import FEATURES, Features, TelemetryRecord
from impactgraph.ml.telemetry import generate_telemetry, generate_training_set

client = TestClient(app)


@pytest.fixture(scope="module", autouse=True)
def model_store(tmp_path_factory):
    d = tmp_path_factory.mktemp("models")
    old = os.environ.get("IMPACTGRAPH_MODEL_DIR")
    os.environ["IMPACTGRAPH_MODEL_DIR"] = str(d)
    M.train_models(_bundle().graph, n_train=3000, n_test=1500, n_estimators=60)
    yield d
    if old is None:
        os.environ.pop("IMPACTGRAPH_MODEL_DIR")
    else:
        os.environ["IMPACTGRAPH_MODEL_DIR"] = old


@pytest.fixture(autouse=True)
def clean_alerts():
    A.ALERTS.clear()


G = _bundle().graph
ATTACK = {"component_id": "stu-ep-byod", "category": "suspicious_student_endpoint", "intensity": 1.0}


def gen(**kw):
    body = {"seed": 7, **kw}
    r = client.post("/api/ml/telemetry/generate", json=body)
    assert r.status_code == 200, r.text
    return r.json()["records"]


# ---- telemetry & features
def test_telemetry_covers_all_nodes_with_all_features_and_is_labelled_synthetic():
    recs = gen()
    assert len(recs) == G.number_of_nodes()
    assert {r["component_id"] for r in recs} == set(G.nodes)
    assert all(set(r["features"]) == set(FEATURES) and r["synthetic"] for r in recs)


def test_telemetry_reproducible_and_seed_sensitive():
    assert gen(seed=3, attacks=[ATTACK]) == gen(seed=3, attacks=[ATTACK])
    assert gen(seed=3) != gen(seed=4)


def test_injected_attack_gets_ground_truth_and_unusual_features():
    recs = {r["component_id"]: r for r in gen(attacks=[ATTACK])}
    assert recs["stu-ep-byod"]["synthetic_ground_truth"] == "suspicious_student_endpoint"
    assert recs["stu-ep-laptops"]["synthetic_ground_truth"] == "normal"
    clean = {r["component_id"]: r for r in gen()}  # same seed, no attack: the attack multiplier is drawn from 5x-80x
    assert recs["stu-ep-byod"]["features"]["unusual_outbound_mb"] > 5 * clean["stu-ep-byod"]["features"]["unusual_outbound_mb"]


@pytest.mark.parametrize("body", [{"attacks": [{"component_id": "nope", "category": "suspicious_student_endpoint"}]},
                                  {"attacks": [{"component_id": "stu-ep-byod", "category": "bogus"}]},
                                  {"windows": 0}, {"components": ["nope"]}, {"attacks": [{"component_id": "stu-ep-byod", "category": "malicious_dependency", "intensity": 2}]}])
def test_generate_rejects_invalid_input(body):
    assert client.post("/api/ml/telemetry/generate", json=body).status_code == 422


def test_feature_validation():
    ok = {f: 1.0 for f in FEATURES}
    Features(**ok)
    for bad in ({**ok, "cpu_util_pct": 101}, {**ok, "bytes_sent": -1}, {**ok, "failed_logins": float("nan")}, {**ok, "extra": 1}):
        with pytest.raises(ValueError):
            Features(**bad)
    missing = dict(ok); missing.pop("dns_requests_per_min")
    with pytest.raises(ValueError):
        Features(**missing)


def test_detect_rejects_bad_records_and_unknown_component():
    rec = gen()[0]
    assert client.post("/api/ml/detect", json={"records": []}).status_code == 422
    assert client.post("/api/ml/detect", json={"records": [{**rec, "component_id": "ghost"}]}).status_code == 422
    bad = {**rec, "features": {**rec["features"], "cpu_util_pct": -5}}
    assert client.post("/api/ml/classify", json={"records": [bad]}).status_code == 422


# ---- models
def test_train_test_separation_and_class_mix():
    a, b = generate_training_set(G, 400, 1), generate_training_set(G, 400, 1 + 1_000_003)
    assert {r.record_id for r in a}.isdisjoint({r.record_id for r in b})
    meta = M.status()
    assert meta["provenance"]["public_datasets_used"] == []
    assert meta["train_class_counts"]["normal"] > meta["train_class_counts"]["suspicious_vendor_access"] > 0


def test_models_status_and_metrics_present():
    s = client.get("/api/ml/models/status").json()
    assert s["loaded"] and s["features"] == FEATURES
    rf, iso = s["metrics"]["random_forest"], s["metrics"]["isolation_forest"]
    assert len(rf["confusion_matrix"]["rows_true_cols_predicted"]) == 5
    assert 0 < iso["false_positive_rate"] < 0.3 and iso["roc_auc"] > 0.7
    assert "NOT UNSW-NB15" in s["metrics"]["data"]


def test_isolation_forest_flags_attack_not_normal_baseline_and_scores_order():
    recs = gen(attacks=[ATTACK])
    res = {r["component_id"]: r for r in client.post("/api/ml/detect", json={"records": recs}).json()["results"]}
    assert res["stu-ep-byod"]["anomaly_flag"] is True
    normals = [v["anomaly_score"] for k, v in res.items() if k != "stu-ep-byod"]
    assert res["stu-ep-byod"]["anomaly_score"] > np.median(normals)
    assert res["stu-ep-byod"]["top_deviations"][0]["z_score_vs_normal_baseline"] > 2


def test_random_forest_classification_probabilities():
    recs = gen(attacks=[ATTACK])
    res = {r["component_id"]: r for r in client.post("/api/ml/classify", json={"records": recs}).json()["results"]}
    r = res["stu-ep-byod"]
    assert r["predicted_attack_category"] == "suspicious_student_endpoint"
    assert abs(sum(r["class_probabilities"].values()) - 1) < 1e-9 and r["confidence"] == max(r["class_probabilities"].values())


def test_inference_reproducible():
    recs = gen(attacks=[ATTACK])
    a = client.post("/api/ml/detect", json={"records": recs}).json()
    assert a == client.post("/api/ml/detect", json={"records": recs}).json()


def test_model_persistence_and_loading(model_store):
    assert (model_store / "ml_models.joblib").exists() and (model_store / "ml_meta.json").exists()
    M._cache.update(path=None, bundle=None)  # force a reload from disk
    b = M.load_models(G, auto_train=False)
    assert set(b) == {"pre", "iso", "rf", "meta"}
    recs = [TelemetryRecord(**r) for r in gen()[:5]]
    assert len(M.detect(b, recs, G)) == 5 and len(M.classify(b, recs, G)) == 5


def test_retrain_with_contamination_assumption(model_store):
    r = client.post("/api/ml/models/train", json={"contamination": 0.01})
    assert r.status_code == 200 and r.json()["contamination"] == 0.01
    assert client.post("/api/ml/models/train", json={"contamination": 0.9}).status_code == 422
    assert M.status()["contamination"] == 0.01
    # restore the module's default model so later alert tests do not depend on this strict 1% assumption
    M.train_models(_bundle().graph, n_train=3000, n_test=1500, n_estimators=60)


# ---- alerts & mapping
def alerts_for(attacks, **kw):
    recs = gen(attacks=attacks)
    r = client.post("/api/ml/alerts/generate", json={"records": recs, **kw})
    assert r.status_code == 200, r.text
    return r.json()["alerts"]


def test_alert_schema_and_scenario_mapping():
    al = {a["component_id"]: a for a in alerts_for([ATTACK])}["stu-ep-byod"]
    for f in ("alert_id", "timestamp", "component_id", "anomaly_score", "anomaly_flag", "predicted_attack_category", "confidence",
              "recommended_scenario", "source_model"):
        assert f in al
    assert al["recommended_scenario"] == "sc-student-device" and al["trigger_eligible"] and al["status"] == "pending_review"
    assert set(A.SCENARIO_MAPPING.values()) == {"sc-student-device", "sc-faculty-credential", "sc-dependency-compromise", "sc-vendor-compromise"}
    assert client.get("/api/ml/alerts").json()[0]["alert_id"] in {a["alert_id"] for a in A.ALERTS.values()}


@pytest.mark.parametrize("comp,cat,sc", [("fac-ep-laptops", "suspicious_faculty_credentials", "sc-faculty-credential"),
                                         ("pkg-log4j-core", "malicious_dependency", "sc-dependency-compromise"),
                                         ("ven-managed-it", "suspicious_vendor_access", "sc-vendor-compromise")])
def test_each_scenario_is_reachable_from_an_alert(comp, cat, sc):
    al = {a["component_id"]: a for a in alerts_for([{"component_id": comp, "category": cat, "intensity": 1.0}])}[comp]
    assert al["predicted_attack_category"] == cat and al["recommended_scenario"] == sc


def test_no_scenario_when_conditions_not_met():
    # student-style attack on a database: anomalous and classified, but the scenario does not apply to that component type
    al = {a["component_id"]: a for a in alerts_for([{"component_id": "db-lms", "category": "suspicious_student_endpoint", "intensity": 1.0}])}
    if "db-lms" in al:
        assert al["db-lms"]["recommended_scenario"] is None and not al["db-lms"]["trigger_eligible"]
    sc, why = A.evaluate_trigger(G, "db-lms", True, "suspicious_student_endpoint", 0.99, 0.5)
    assert sc is None and "does not apply" in why
    assert A.evaluate_trigger(G, "stu-ep-byod", False, "suspicious_student_endpoint", 0.99, 0.5)[0] is None
    assert A.evaluate_trigger(G, "stu-ep-byod", True, "normal", 0.99, 0.5)[0] is None
    assert A.evaluate_trigger(G, "stu-ep-byod", True, "suspicious_student_endpoint", 0.3, 0.5)[0] is None
    assert A.evaluate_trigger(G, "stu-ep-byod", True, "suspicious_student_endpoint", 0.9, 0.5)[0] == "sc-student-device"


def test_normal_telemetry_mostly_creates_no_alerts_and_never_compromises_nodes():
    alerts = alerts_for([])
    assert len(alerts) < 0.25 * G.number_of_nodes()
    assert all(a["status"] == "pending_review" and a["simulation_id"] is None for a in alerts)


# ---- confirmed trigger -> Monte Carlo
def test_trigger_requires_explicit_confirmation():
    al = {a["component_id"]: a for a in alerts_for([ATTACK])}["stu-ep-byod"]
    assert client.post(f"/api/ml/alerts/{al['alert_id']}/trigger", json={}).status_code == 400
    assert client.post(f"/api/ml/alerts/{al['alert_id']}/trigger", json={"confirm": False}).status_code == 400
    assert A.ALERTS[al["alert_id"]]["status"] == "pending_review"
    assert client.post("/api/ml/alerts/al-missing/trigger", json={"confirm": True}).status_code == 404


def test_trigger_blocked_for_ineligible_alert():
    a = A.build_alert(G, {"record_id": "x", "component_id": "db-lms", "timestamp": __import__("datetime").datetime(2026, 1, 1),
                          "anomaly_score": 0.7, "anomaly_flag": True, "top_deviations": []},
                      {"predicted_attack_category": "suspicious_student_endpoint", "confidence": 0.9, "class_probabilities": {}}, 0.5)
    A.store(a)
    assert client.post(f"/api/ml/alerts/{a.alert_id}/trigger", json={"confirm": True}).status_code == 409


def test_ml_to_monte_carlo_integration_matches_direct_run():
    al = {a["component_id"]: a for a in alerts_for([ATTACK])}["stu-ep-byod"]
    r = client.post(f"/api/ml/alerts/{al['alert_id']}/trigger", json={"confirm": True, "trials": 500, "seed": 11})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["scenario_id"] == "sc-student-device" and out["entry_point"]["node"] == "stu-ep-byod"
    assert out["entry_point"]["initial_probability"] == 0.8  # scenario's own value, not ML confidence
    sim = client.get(f"/api/simulations/{out['simulation_id']}").json()
    direct = client.post("/api/simulations/run", json={"scenario_id": "sc-student-device", "trials": 500, "seed": 11,
                         "entry_override": [{"node": "stu-ep-byod", "initial_probability": 0.8}]}).json()
    assert sim["summary"]["expected_compromised_components"] == direct["summary"]["expected_compromised_components"]
    got = {a["alert_id"]: a for a in client.get("/api/ml/alerts").json()}[al["alert_id"]]
    assert got["status"] == "confirmed_simulated" and got["simulation_id"] == out["simulation_id"]


def test_trigger_with_reactive_containment_and_existing_scenarios_untouched():
    al = {a["component_id"]: a for a in alerts_for([{"component_id": "ven-managed-it", "category": "suspicious_vendor_access", "intensity": 1.0}])}["ven-managed-it"]
    r = client.post(f"/api/ml/alerts/{al['alert_id']}/trigger", json={"confirm": True, "trials": 300, "reactive": {"detection_delay": 2}})
    assert r.status_code == 200
    assert {s["id"] for s in client.get("/api/scenarios").json()} >= set(A.SCENARIO_MAPPING.values())


def test_clear_alerts_requires_confirm():
    alerts_for([ATTACK])
    assert client.delete("/api/ml/alerts").status_code == 400 and A.ALERTS
    assert client.delete("/api/ml/alerts?confirm=true").json()["cleared"] > 0 and not A.ALERTS


def test_generation_and_training_data_reproducible_across_processes():
    """Python hash randomisation must not change generated data (regression test: set iteration order)."""
    import hashlib, subprocess, sys
    code = ("import hashlib;from impactgraph.api.state import _bundle;from impactgraph.ml.telemetry import generate_telemetry, generate_training_set;"
            "g=_bundle().graph;a=generate_training_set(g,600,5);b=generate_telemetry(g,3,random_attacks=6);"
            "print(hashlib.sha1((''.join(r.model_dump_json() for r in a+b)).encode()).hexdigest())")
    outs = {subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONHASHSEED": h}, capture_output=True, text=True, check=True).stdout.strip()
            for h in ("1", "2", "3")}
    assert len(outs) == 1, outs

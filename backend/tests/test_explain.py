"""Explainability: explanations must be faithful to the engine (re-simulation reproduces every claimed number)."""
import pytest
from fastapi.testclient import TestClient

from impactgraph.api.main import app
from impactgraph.continuity import evaluate_cut
from impactgraph.simulation import SimulationConfig, get_scenario, simulate_raw
from impactgraph.simulation.explain import _masks, _metrics, explain

from simhelpers import graph as mkgraph, node, rel, rule, scenario

client = TestClient(app)
SCENARIOS = ["sc-student-device", "sc-faculty-credential", "sc-dependency-compromise", "sc-vendor-compromise"]


@pytest.fixture(scope="module")
def results(bundle):
    out = {}
    for sid in SCENARIOS:
        sc = get_scenario(bundle.dataset, sid)
        out[sid] = (sc, explain(bundle.graph, sc, SimulationConfig(scenario_id=sid, trials=600, seed=7)))
    return out


@pytest.mark.parametrize("sid", SCENARIOS)
def test_recommended_cuts_are_admissible_and_reproducible(bundle, results, sid):
    g = bundle.graph
    sc, r = results[sid]
    cut = r["after_cuts"]["relationships_cut"]
    assert evaluate_cut(g, g.graph["continuity_rules"], cut).admissible
    assert r["after_cuts"]["continuity"]["admissible"]
    for c in r["recommended_cuts"]:
        assert not c["essential"]
        assert c["marginal_impact_reduction"] > 0
    # the "after" numbers are exactly what the engine gives for that cut-set (same seed)
    cfg = SimulationConfig(scenario_id=sid, trials=600, seed=7, blocked_relationships=cut)
    raw = simulate_raw(g, sc, cfg)
    w, crit, _ = _masks(g, sc, cfg, raw.node_ids)
    m = _metrics(raw, w, crit)
    assert m["expected_impact"] == pytest.approx(r["after_cuts"]["expected_impact"])
    assert m["probability_reach_critical"] == pytest.approx(r["after_cuts"]["probability_reach_critical"])
    assert r["after_cuts"]["expected_impact"] <= r["baseline"]["expected_impact"]


@pytest.mark.parametrize("sid", SCENARIOS)
def test_hop_factors_recompose_hop_probability(results, sid):
    _, r = results[sid]
    assert r["why_attack"]["attack_paths"], "every bundled scenario reaches a target asset"
    for p in r["why_attack"]["attack_paths"]:
        for h in p["hops"]:
            f = h["factors"]
            assert f["p_attack"] * (1 - f["control_reduction"]) == pytest.approx(h["hop_probability"])
            assert h["attribution"]["legitimate_access_share"] + h["attribution"]["vulnerability_share"] == pytest.approx(1.0)
            assert h["unprotected"] == (not f["controls"])
        assert p["nodes"][-1] == p["target"]


@pytest.mark.parametrize("sid", SCENARIOS)
def test_rejected_links_really_break_continuity(bundle, results, sid):
    g = bundle.graph
    _, r = results[sid]
    for l in r["link_analysis"]["links"]:
        verdict = evaluate_cut(g, g.graph["continuity_rules"], [l["edge_id"]]).admissible
        assert (l["status"] == "rejected_continuity") == (not verdict)
    assert {n["edge_id"] for n in r["not_cut"]} == {l["edge_id"] for l in r["link_analysis"]["links"] if l["status"] == "rejected_continuity"}


def test_same_seed_same_explanation(bundle):
    sc = get_scenario(bundle.dataset, "sc-vendor-compromise")
    a = explain(bundle.graph, sc, SimulationConfig(scenario_id=sc.id, trials=300, seed=3))
    b = explain(bundle.graph, sc, SimulationConfig(scenario_id=sc.id, trials=300, seed=3))
    assert a == b


def test_bottleneck_link_is_chosen_first():
    # entry -> hub -> crown jewel; entry -> side.  Cutting entry->hub removes both hub and crown jewel.
    g = mkgraph([node("e", crit=1), node("h", crit=3), node("c", crit=5), node("x", crit=1)],
                [rel("e", "h", p=0.9), rel("h", "c", p=0.9), rel("e", "x", p=0.9)])
    sc = scenario([("e", 1.0)], [rule("r", "network_connection")], target_assets=["c"])
    r = explain(g, sc, SimulationConfig(scenario_id="t", trials=400, seed=1), max_cuts=2)
    assert r["recommended_cuts"][0]["edge_id"] == "netw__e__h"
    assert r["after_cuts"]["probability_reach_critical"] == 0.0
    hop = r["why_attack"]["attack_paths"][0]["hops"]
    assert [h["edge_id"] for h in hop] == ["netw__e__h", "netw__h__c"]
    assert all(h["unprotected"] for h in hop)


def test_explain_api():
    r = client.post("/api/explain", json={"scenario_id": "sc-student-device", "trials": 300, "seed": 1, "max_cuts": 2})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["headline"] and len(body["recommended_cuts"]) <= 2 and body["method"] and body["caveats"]
    assert client.post("/api/explain", json={"scenario_id": "nope"}).status_code == 404
    assert client.post("/api/explain", json={"scenario_id": "sc-student-device", "trials": 50}).status_code == 422

"""Scenario/engine tests against the 122-node synthetic campus graph."""
import math

import pytest

from impactgraph.models import EntryPoint
from impactgraph.simulation import (SimulationConfig, build_transition_table, candidate_preventive_ids, compare,
                                    compute_probabilities, default_variants, get_scenario, resolve_controls,
                                    run_simulation, simulate_raw)

IDS = ["sc-student-device", "sc-faculty-credential", "sc-dependency-compromise", "sc-vendor-compromise",
       "sc-lab-workstation", "sc-iot-device", "sc-iot-vendor-cloud", "sc-assessment-platform", "sc-bank-fee-api"]


@pytest.fixture(scope="module")
def runs(bundle):
    return {sid: run_simulation(bundle.graph, get_scenario(bundle.dataset, sid), SimulationConfig(scenario_id=sid, trials=2000))
            for sid in IDS}


def sc_of(bundle, sid):
    return get_scenario(bundle.dataset, sid)


def test_all_scenarios_defined_with_required_fields(dataset):
    assert [s.id for s in dataset.scenarios] == IDS
    for s in dataset.scenarios:
        assert s.category and s.description and s.entry_points and s.applicable_node_types and s.transition_rules
        assert s.preconditions and s.required_permissions and s.target_assets and s.potential_impact
        assert s.relevant_control_types and s.condition_probabilities and "HYPOTHETICAL" in s.assumptions
        assert all(0 < e.initial_probability <= 1 for e in s.entry_points)


@pytest.mark.parametrize("sid", IDS)
def test_all_scenarios_run_with_valid_outputs(runs, sid):
    r = runs[sid]
    s = r.summary
    assert s["trials"] == 2000 and s["probability_any_entry_compromised"] > 0
    assert 0 < s["expected_compromised_components"] < 122
    assert 0 <= s["probability_reach_critical_asset"] <= 1 and 0 < s["expected_impact_fraction"] < 1
    assert all(0 <= n.compromise_probability <= 1 and n.ci95_low <= n.compromise_probability <= n.ci95_high for n in r.nodes)
    assert r.top_paths and r.visualization["edges"] and r.visualization["sample_trials"]
    assert "HYPOTHETICAL" in r.model_notice and r.timing["total_seconds"] > 0


@pytest.mark.parametrize("sid", IDS)
def test_attack_paths_are_valid_graph_walks(bundle, runs, sid):
    g, sc = bundle.graph, sc_of(bundle, sid)
    entries = {e.node for e in sc.entry_points}
    for p in runs[sid].top_paths + runs[sid].best_path_per_target:
        assert p.nodes[0] in entries and p.nodes[-1] == p.target and p.hops == len(p.steps)
        for prev, st in zip(p.nodes, p.steps):
            assert st["from"] == prev
            u, v = (st["from"], st["to"]) if st["direction"] == "forward" else (st["to"], st["from"])
            assert g.has_edge(u, v, key=st["edge_id"])  # real stored edge, traversed in the declared direction
            assert 0 < st["hop_probability"] <= 1
        assert len(set(p.nodes)) == len(p.nodes)  # simple path


def test_dependency_scenario_edge_direction(bundle):
    g, sc = bundle.graph, sc_of(bundle, "sc-dependency-compromise")
    table = build_transition_table(g, sc)
    sw = [t for t in table if t.rel_type == "software_dependency"]
    assert sw and all(t.direction == "reverse" for t in sw)
    for t in sw:  # attacker side is the package/dependency, victim is the dependent
        assert g.nodes[t.src]["type"] == "software_dependency" and g.has_edge(t.dst, t.src, key=t.edge_key)
    assert not any(t.dst.startswith("pkg-") and g.nodes[t.src]["type"] == "application" and t.rel_type == "software_dependency" for t in table)


def test_compromised_package_reaches_dependent_applications(bundle):
    g = bundle.graph
    sc = sc_of(bundle, "sc-dependency-compromise").model_copy(update={"entry_points": [EntryPoint(node="pkg-log4j-core", initial_probability=1.0)]})
    r = run_simulation(g, sc, SimulationConfig(scenario_id=sc.id, trials=3000, seed=7, control_set="none"))
    p = {n.id: n.compromise_probability for n in r.nodes}
    for consumer in ("app-erp", "app-finance", "svc-sso-idp"):  # direct log4j consumers
        assert p[consumer] > 0.2
    assert p["app-student-portal"] < p["app-erp"]  # does not use log4j
    assert p["pkg-django"] == 0.0 or p["pkg-django"] < 0.05  # packages are never reached by traversing dependents->package
    # exact: first hop probability = 0.30 (edge) * 1.0 (package_compromise) with vulnerability uplift on app-finance? none -> 0.3 (+uplift if vuln)
    erp = next(t for t in build_transition_table(g, sc) if t.src == "pkg-log4j-core" and t.dst == "app-erp")
    assert erp.base == pytest.approx(0.3)


def test_vendor_reach_limited_to_explicit_relationships(bundle):
    g, sc = bundle.graph, sc_of(bundle, "sc-vendor-compromise")
    table = build_transition_table(g, sc)
    for t in table:
        if g.nodes[t.src]["type"] in ("vendor", "api", "cloud_service"):
            assert t.rel_type != "network_connection"  # no blanket network reach from external parties
            assert g.has_edge(*((t.src, t.dst) if t.direction == "forward" else (t.dst, t.src)), key=t.edge_key)
    vendor_targets = {t.dst for t in table if t.src == "ven-library-saas"}
    assert vendor_targets == {"app-library"}  # supplies + management only touch its own product


@pytest.mark.parametrize("sid", ["sc-iot-vendor-cloud", "sc-assessment-platform", "sc-bank-fee-api"])
def test_new_third_party_scenarios_use_only_explicit_relationships(bundle, sid):
    g, sc = bundle.graph, sc_of(bundle, sid)
    for t in build_transition_table(g, sc):
        if g.nodes[t.src]["type"] in ("vendor", "api", "cloud_service"):
            assert t.rel_type != "network_connection"


def test_bank_reach_follows_its_modelled_relationships(bundle):
    table = build_transition_table(bundle.graph, sc_of(bundle, "sc-bank-fee-api"))
    assert {t.dst for t in table if t.src == "ven-kotak-bank"} == {"api-kotak-fees", "cld-kotak-payment-page",
                                                                     "cld-kotak-corporate-banking", "bnk-branch-devices"}
    assert {t.dst for t in table if t.src == "api-kotak-fees"} == {"app-sap"}  # forged responses reach only the caller
    assert {t.dst for t in table if t.src == "cld-kotak-corporate-banking"} == {"adm-ep-finance"}
    assert {t.dst for t in table if t.src == "cld-kotak-payment-page"} == {"stu-ep-laptops", "stu-ep-mobiles", "stu-ep-byod"}
    assert any(t.src == "bnk-branch-devices" and t.rel_type == "network_connection" for t in table)  # on the college LAN


def test_branch_segmentation_cuts_the_branch_network_route(bundle):
    sc = sc_of(bundle, "sc-bank-fee-api")
    run = lambda **kw: run_simulation(bundle.graph, sc, SimulationConfig(scenario_id=sc.id, trials=2000, seed=5, **kw))
    base, seg = run(), run(extra_controls=["ctl-seg-bank-branch"])
    p = lambda r, n: next(x.compromise_probability for x in r.nodes if x.id == n)
    assert p(seg, "core-dist-admin") < p(base, "core-dist-admin")
    assert seg.summary["expected_impact_score"] < base.summary["expected_impact_score"]


def test_iot_and_saas_entry_paths_follow_the_modelled_links(runs):
    first = lambda sid: {tuple(p.nodes[:2]) for p in runs[sid].top_paths}
    assert ("iot-hostel-biometric", "app-hostel-mgmt") in first("sc-iot-device")
    assert ("cld-quiklrn", "app-sap") in first("sc-assessment-platform")
    assert ("cld-bus-tracking", "app-website") in first("sc-iot-vendor-cloud")


def test_new_controls_reduce_their_scenarios(bundle):
    def impact(sid, **kw):
        return run_simulation(bundle.graph, sc_of(bundle, sid), SimulationConfig(scenario_id=sid, trials=2000, seed=5, **kw)).summary["expected_impact_score"]
    assert impact("sc-iot-device", extra_controls=["ctl-seg-iot"]) < impact("sc-iot-device")
    # the SaaS block lists QuiKLRN's trust link into SAP; it only helps if applied before the first hop (reactive is too late)
    r = run_simulation(bundle.graph, sc_of(bundle, "sc-assessment-platform"),
                       SimulationConfig(scenario_id="sc-assessment-platform", trials=500, seed=5, reactive={"controls": ["ctl-comm-block-saas"]}))
    assert any("trus__cld-quiklrn__app-sap" in a["blocked_relationships"] for a in r.reactive["actions"])
    assert impact("sc-assessment-platform", blocked_relationships=["trus__cld-quiklrn__app-sap"]) < impact("sc-assessment-platform")


def test_faculty_scenario_has_no_raw_network_movement(bundle):
    assert not any(t.rel_type == "network_connection" for t in build_transition_table(bundle.graph, sc_of(bundle, "sc-faculty-credential")))


def test_external_internet_never_compromised(runs):
    for r in runs.values():
        assert all(n.compromise_probability == 0 for n in r.nodes if n.type == "external_network")


def test_baseline_controls_reduce_risk_on_every_scenario(bundle):
    for sid in IDS:
        sc = sc_of(bundle, sid)
        out = compare(bundle.graph, sc, SimulationConfig(scenario_id=sid, trials=2000, seed=9), default_variants(bundle.graph, sc))
        m = {v["name"]: v["metrics"] for v in out["variants"]}
        assert m["no_controls"]["expected_compromised_components"] > m["baseline"]["expected_compromised_components"] \
            > m["baseline_plus_candidate_preventive"]["expected_compromised_components"]
        assert m["no_controls"]["expected_impact_score"] > m["baseline"]["expected_impact_score"] > m["baseline_plus_candidate_preventive"]["expected_impact_score"]
        assert all(p["trials_larger_blast"] == 0 for p in out["paired"].values())  # common random numbers


def test_candidate_controls_change_results_and_are_not_applied_by_default(bundle):
    sc = sc_of(bundle, "sc-vendor-compromise")
    active, _ = resolve_controls(bundle.graph, sc, "baseline", [])
    assert all(c["deployed"] for c in active)
    cands = candidate_preventive_ids(bundle.graph, sc)
    assert "ctl-vendor-restriction" in cands and "ctl-mfa-vpn" in cands
    active, _ = resolve_controls(bundle.graph, sc, "baseline", ["ctl-vendor-restriction"])
    assert "ctl-vendor-restriction" in {c["id"] for c in active}


def test_campus_reproducible(bundle):
    sc = sc_of(bundle, "sc-student-device")
    cfg = SimulationConfig(scenario_id=sc.id, trials=500, seed=123)
    a, b = run_simulation(bundle.graph, sc, cfg), run_simulation(bundle.graph, sc, cfg)
    assert a.simulation_id == b.simulation_id and a.nodes == b.nodes and a.summary == b.summary
    assert a.visualization == b.visualization and a.top_paths == b.top_paths
    c = run_simulation(bundle.graph, sc, cfg.model_copy(update={"seed": 124}))
    assert c.nodes != a.nodes


# ---------------------------------------------------------------- hairpin: core -> perimeter firewall -> WAF -> DMZ
def test_hairpin_path_exists_and_acl_controls_reduce_it_without_hiding_it(bundle):
    g = bundle.graph
    sc = sc_of(bundle, "sc-student-device")
    hop1 = "netw__core-sw-a__per-perimeter-firewall"
    hop2 = "netw__per-perimeter-firewall__per-waf"
    hop3 = "netw__per-waf__dmz-switch"
    table = build_transition_table(g, sc)
    by_edge = {t.edge_key: t for t in table}
    assert all(h in by_edge for h in (hop1, hop2, hop3))  # the topological path is present, not deleted
    for ctl_set, label in (("none", "none"), ("baseline", "baseline")):
        active, _ = resolve_controls(g, sc, ctl_set, [])
        ps, ex = compute_probabilities(g, sc, table, active, frozenset())
        res = {h: (ps[by_edge[h].idx], ex[by_edge[h].idx]) for h in (hop1, hop2, hop3)}
        if label == "none":
            none_p = {h: v[0] for h, v in res.items()}
            assert none_p[hop1] == pytest.approx(0.15) and none_p[hop2] == pytest.approx(0.45)
        else:
            # ACL on the perimeter firewall applies when entering it (hop1) and when leaving it (hop2); WAF control on hop2
            assert "ctl-perimeter-acl" in res[hop1][1]["controls"] and "ctl-perimeter-acl" in res[hop2][1]["controls"]
            assert "ctl-waf" in res[hop2][1]["controls"]
            eff = g.graph["controls"]
            for h in (hop1, hop2):  # residual-risk product over exactly the controls reported as applied
                resid = math.prod(1 - eff[c]["assumed_effectiveness"] for c in res[h][1]["controls"])
                assert res[h][0] == pytest.approx(none_p[h] * resid)
            assert set(res[hop1][1]["controls"]) == {"ctl-perimeter-acl", "ctl-ids-baseline"}  # ids: zone-targeted, victim side
            assert set(res[hop2][1]["controls"]) == {"ctl-perimeter-acl", "ctl-waf", "ctl-ids-baseline"}
            base_p = {h: res[h][0] for h in (hop1, hop2)}
            assert all(p > 0 for p, _ in res.values())  # reduced, not removed
    # simulate the hairpin in isolation: attacker on core-sw-a, network movement only, internal firewall links cut (what-if)
    iso = sc.model_copy(update={"entry_points": [EntryPoint(node="core-sw-a", initial_probability=1.0)],
                                "transition_rules": [r for r in sc.transition_rules if r.id == "net-lateral"]})
    cut = ["netw__core-sw-a__core-internal-firewall"]
    n = 10000
    est = {}
    for cs in ("none", "baseline"):
        r = run_simulation(g, iso, SimulationConfig(scenario_id=iso.id, trials=n, seed=5, control_set=cs, blocked_relationships=cut))
        est[cs] = next(x.compromise_probability for x in r.nodes if x.id == "per-waf")
    exp_none, exp_base = 0.15 * 0.45, base_p[hop1] * base_p[hop2]
    assert abs(est["none"] - exp_none) < 5 * math.sqrt(exp_none * (1 - exp_none) / n)
    assert abs(est["baseline"] - exp_base) < 5 * math.sqrt(exp_base * (1 - exp_base) / n) + 1e-3
    assert 0 < est["baseline"] < est["none"]


def test_performance_default_trials_is_fast(bundle):
    import time
    for sid in IDS:
        t = time.perf_counter()
        run_simulation(bundle.graph, sc_of(bundle, sid), SimulationConfig(scenario_id=sid))
        assert time.perf_counter() - t < 5.0  # loose bound; actual numbers are in docs/SIMULATION_MODEL.md


def test_scenario_validation_catches_bad_references(dataset):
    from impactgraph.graph import validate_dataset
    ds = dataset.model_copy(deep=True)
    ds.scenarios[0].entry_points[0].node = "ghost"
    ds.scenarios[1].target_assets.append("ghost2")
    ds.scenarios[2].entry_points[0].node = "ext-internet"  # non-applicable type
    errs = validate_dataset(ds).errors
    assert any("unknown entry node 'ghost'" in e for e in errs) and any("ghost2" in e for e in errs) and any("non-applicable" in e for e in errs)


def test_given_attack_started_metrics_are_the_conditional_averages(bundle):
    import numpy as np
    sc = sc_of(bundle, "sc-bank-fee-api")
    cfg = SimulationConfig(scenario_id=sc.id, trials=2000, seed=42)
    s = run_simulation(bundle.graph, sc, cfg).summary
    g = s["given_attack_started"]
    assert g["fraction_of_trials"] == pytest.approx(s["probability_any_entry_compromised"])
    # unconditional mean = P(started) x conditional mean (trials that never started compromise nothing)
    assert s["expected_compromised_components"] == pytest.approx(g["fraction_of_trials"] * g["expected_compromised_components"])
    assert s["expected_impact_score"] == pytest.approx(g["fraction_of_trials"] * g["expected_impact_score"])
    assert g["expected_compromised_components"] > s["expected_compromised_components"]
    raw = simulate_raw(bundle.graph, sc, cfg)
    started = np.zeros(raw.comp.shape[0], dtype=bool)
    for e in raw.entries:
        started |= raw.comp[:, e[0]] & (raw.par[:, e[0]] == -1)
    assert g["expected_compromised_components"] == pytest.approx(raw.comp[started].sum(1).mean())

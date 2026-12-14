from fastapi import APIRouter, HTTPException

from impactgraph.continuity import evaluate_cut
from impactgraph.simulation import SimulationConfig, compare_strategies, get_scenario, rank_controls
from impactgraph.simulation.reactive import BUILTIN_ACTIONS, KIND_BY_CONTROL_TYPE

from .limits import heavy
from .schemas import AdmissibilityRequest, MitigationCompareRequest
from .state import _bundle

router = APIRouter(prefix="/api", tags=["mitigation"])


@router.get("/reactive-actions")
def reactive_actions():
    g = _bundle().graph
    acts = [{"id": c["id"], "kind": KIND_BY_CONTROL_TYPE[c["type"]], "name": c["name"], "source": "dataset",
             "assumed_effectiveness": c["assumed_effectiveness"], "implementation_cost": c["implementation_cost"],
             "operational_impact": c["operational_impact"], "targets_nodes": c["targets_nodes"], "targets_zones": c["targets_zones"]}
            for c in g.graph["controls"].values() if c["category"] == "reactive" and c["type"] in KIND_BY_CONTROL_TYPE]
    acts += [{"id": k, "kind": v["kind"], "name": v["name"], "source": "built-in", "assumed_effectiveness": v["assumed_effectiveness"],
              "implementation_cost": v["implementation_cost"], "operational_impact": v["operational_impact"],
              "targets_nodes": [], "targets_zones": []} for k, v in BUILTIN_ACTIONS.items()]
    return sorted(acts, key=lambda a: a["id"])


@router.post("/mitigations/compare")
def mitigations_compare(req: MitigationCompareRequest):
    b = _bundle()
    try:
        sc = get_scenario(b.dataset, req.scenario_id)
    except KeyError:
        raise HTTPException(404, f"Unknown scenario {req.scenario_id}")
    base = SimulationConfig(scenario_id=req.scenario_id, trials=req.trials, seed=req.seed, entry_override=req.entry_override)
    try:
        with heavy():
            out = compare_strategies(b.graph, sc, base, req.reactive, req.preventive_controls)
            if req.rank_controls:
                out["control_ranking"] = rank_controls(b.graph, sc, base, req.reactive)
    except ValueError as e:
        raise HTTPException(422, str(e))
    return out


@router.post("/mitigations/admissibility")
def admissibility(req: AdmissibilityRequest):
    b = _bundle()
    g = b.graph
    keys = {k for *_, k in g.edges(keys=True)}
    bad = [r for r in req.relationships if r not in keys] + [n for n in req.nodes if n not in g]
    if bad:
        raise HTTPException(422, f"Unknown ids: {bad}")
    return evaluate_cut(g, b.dataset.continuity_rules, req.relationships, req.nodes).to_dict()

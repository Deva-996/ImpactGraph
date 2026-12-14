"""ImpactGraph FastAPI app: dataset/graph, scenarios, simulations (see routes_sbom / routes_mitigation for SBOM and mitigation)."""
from __future__ import annotations

import os
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from impactgraph import __version__
from .limits import MAX_UPLOAD_BYTES, heavy
from . import routes_explain, routes_mitigation, routes_ml, routes_ml_public, routes_sbom
from .state import MAX_STORED as _MAX_STORED, RESULTS as _RESULTS, _bundle
from impactgraph.continuity import check_continuity
from impactgraph.graph import summarize
from impactgraph.simulation import (MAX_TRIALS, SimulationConfig, compare, default_variants, get_scenario,
                                    run_simulation)

app = FastAPI(title="ImpactGraph API", version=__version__)
# local development: the Vite dev server / preview run on another origin; only loopback origins (any port) are allowed.
# Extra origins can be added with IMPACTGRAPH_CORS_ORIGINS="https://a.example,https://b.example".
app.add_middleware(CORSMiddleware, allow_origin_regex=r"^http://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$",
                   allow_origins=[o for o in os.environ.get("IMPACTGRAPH_CORS_ORIGINS", "").split(",") if o],
                   allow_methods=["*"], allow_headers=["*"])


@app.middleware("http")
async def limit_upload_size(request: Request, call_next):
    """Reject oversized request bodies early (Content-Length based; protects the SBOM upload and the ML record endpoints)."""
    cl = request.headers.get("content-length")
    if request.method in ("POST", "PUT") and cl and cl.isdigit() and int(cl) > MAX_UPLOAD_BYTES:
        return JSONResponse({"detail": f"Request body too large (limit {MAX_UPLOAD_BYTES} bytes)"}, status_code=413)
    return await call_next(request)


app.include_router(routes_sbom.router)
app.include_router(routes_explain.router)
app.include_router(routes_mitigation.router)
app.include_router(routes_ml.router)
app.include_router(routes_ml_public.router)


@app.get("/health")
def health():
    return {"status": "ok", "version": __version__}


@app.get("/api/dataset")
def dataset():
    b = _bundle()
    return {"metadata": b.dataset.metadata, "summary": summarize(b.graph), "warnings": b.report.warnings}


@app.get("/api/graph")
def graph():
    b = _bundle()
    g = b.graph
    return {
        "nodes": [{"id": n, **d} for n, d in g.nodes(data=True)],
        "edges": [{"id": k, "source": u, "target": v, **d} for u, v, k, d in g.edges(keys=True, data=True)],
        "zones": list(g.graph["zones"].values()),
    }


@app.get("/api/nodes/{node_id}")
def node(node_id: str):
    g = _bundle().graph
    if node_id not in g:
        raise HTTPException(404, f"Unknown node {node_id}")
    return {"id": node_id, **g.nodes[node_id]}


@app.get("/api/continuity")
def continuity():
    b = _bundle()
    return [r.__dict__ for r in check_continuity(b.graph, b.dataset.continuity_rules)]


# ---------------------------------------------------------------- scenarios & simulation


def _scenario_or_404(sid: str):
    try:
        return get_scenario(_bundle().dataset, sid)
    except KeyError:
        raise HTTPException(404, f"Unknown scenario {sid}")


@app.get("/api/scenarios")
def scenarios():
    return [{"id": s.id, "name": s.name, "category": s.category, "description": s.description,
             "entry_points": [e.model_dump() for e in s.entry_points], "target_assets": s.target_assets,
             "mitre_techniques": s.mitre_techniques, "potential_impact": s.potential_impact,
             "relevant_control_types": [str(t) for t in s.relevant_control_types]}
            for s in _bundle().dataset.scenarios]


@app.get("/api/scenarios/{scenario_id}")
def scenario(scenario_id: str):
    return _scenario_or_404(scenario_id).model_dump(mode="json")


@app.get("/api/controls")
def controls():
    return list(_bundle().graph.graph["controls"].values())


@app.post("/api/simulations/run")
def run(cfg: SimulationConfig):
    sc = _scenario_or_404(cfg.scenario_id)
    try:
        with heavy():
            res = run_simulation(_bundle().graph, sc, cfg).model_dump(mode="json")
    except ValueError as e:
        raise HTTPException(422, str(e))
    _RESULTS[res["simulation_id"]] = res
    _RESULTS.move_to_end(res["simulation_id"])
    while len(_RESULTS) > _MAX_STORED:
        _RESULTS.popitem(last=False)
    return res


@app.get("/api/simulations")
def list_simulations():
    """Read-only: recent runs held in memory by this server process (newest first), compact summaries."""
    out = []
    for sid, r in reversed(list(_RESULTS.items())):
        c = r["config"]
        out.append({"simulation_id": sid, "scenario_id": r["scenario"]["id"], "scenario_name": r["scenario"]["name"], "trials": c["trials"],
                    "seed": c["seed"], "control_set": c["control_set"], "reactive": c.get("reactive") is not None,
                    "extra_controls": len(c.get("extra_controls", [])), "entry_override": bool(c.get("entry_override")),
                    "expected_compromised_components": r["summary"]["expected_compromised_components"],
                    "probability_reach_critical_asset": r["summary"]["probability_reach_critical_asset"],
                    "expected_impact_score": r["summary"]["expected_impact_score"], "total_seconds": r["timing"]["total_seconds"]})
    return out


@app.delete("/api/simulations")
def clear_simulations(confirm: bool = False):
    """Explicitly clear the in-memory run history (demo reset). Requires ?confirm=true."""
    if not confirm:
        raise HTTPException(400, "This clears all stored simulation results. Repeat with ?confirm=true to proceed.")
    n = len(_RESULTS)
    _RESULTS.clear()
    return {"cleared": n}


@app.get("/api/simulations/{simulation_id}")
def get_simulation(simulation_id: str):
    if simulation_id not in _RESULTS:
        raise HTTPException(404, "Simulation not found (results are kept in memory for this server process)")
    return _RESULTS[simulation_id]


class CompareRequest(BaseModel):
    scenario_id: str
    trials: int = Field(2000, ge=1, le=MAX_TRIALS)
    seed: int = Field(42, ge=0)
    variants: Optional[dict[str, dict]] = Field(None, description="name -> {control_set, extra_controls, blocked_relationships}; first is the reference")
    include_results: bool = False


@app.post("/api/simulations/compare")
def compare_runs(req: CompareRequest):
    sc = _scenario_or_404(req.scenario_id)
    g = _bundle().graph
    base = SimulationConfig(scenario_id=req.scenario_id, trials=req.trials, seed=req.seed)
    try:
        with heavy():
            out = compare(g, sc, base, req.variants or default_variants(g, sc))
    except ValueError as e:
        raise HTTPException(422, str(e))
    if not req.include_results:
        out.pop("results")
    return out

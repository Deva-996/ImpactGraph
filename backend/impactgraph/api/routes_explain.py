"""Explainability API: why an attack spreads in the simulation and why specific link cuts contain it."""
from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from impactgraph.models import EntryPoint
from impactgraph.simulation import MAX_TRIALS, SimulationConfig, get_scenario
from impactgraph.simulation.explain import MAX_CANDIDATES, MAX_CUTS, explain

from .limits import heavy
from .state import _bundle

router = APIRouter(prefix="/api", tags=["explain"])


class ExplainRequest(BaseModel):
    scenario_id: str
    trials: int = Field(2000, ge=100, le=MAX_TRIALS)
    seed: int = Field(42, ge=0)
    control_set: Literal["none", "baseline"] = "baseline"
    extra_controls: list[str] = Field(default_factory=list)
    entry_override: Optional[list[EntryPoint]] = None
    max_candidates: int = Field(MAX_CANDIDATES, ge=1, le=40, description="links evaluated by counterfactual cut")
    max_cuts: int = Field(MAX_CUTS, ge=1, le=12, description="largest recommended cut-set")
    review_links: Optional[list[str]] = Field(None, max_length=1000, description="explain THESE links (e.g. a containment plan's cuts) instead of searching")


@router.post("/explain")
def explain_attack(req: ExplainRequest):
    """Explain the attack (entry, paths, per-hop causes, unprotected links) and recommend admissible link cuts with reasons.

    Every number comes from re-running the Monte Carlo engine with the same seed (counterfactuals); nothing is generated text
    from a language model. Results describe the HYPOTHETICAL synthetic model."""
    b = _bundle()
    try:
        sc = get_scenario(b.dataset, req.scenario_id)
    except KeyError:
        raise HTTPException(404, f"Unknown scenario {req.scenario_id}")
    cfg = SimulationConfig(scenario_id=req.scenario_id, trials=req.trials, seed=req.seed, control_set=req.control_set,
                           extra_controls=req.extra_controls, entry_override=req.entry_override)
    try:
        with heavy():
            return explain(b.graph, sc, cfg, max_candidates=req.max_candidates, max_cuts=req.max_cuts,
                           review_links=req.review_links)
    except ValueError as e:
        raise HTTPException(422, str(e))

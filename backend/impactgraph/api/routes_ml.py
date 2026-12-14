"""ML detection API: synthetic telemetry, anomaly detection, attack classification, alerts and user-confirmed scenario triggers."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from impactgraph.ml import alerts as A
from impactgraph.ml import models as M
from impactgraph.ml.features import ATTACK_CLASSES, TelemetryRecord
from impactgraph.ml.telemetry import generate_telemetry
from impactgraph.simulation import SimulationConfig, get_scenario, run_simulation
from impactgraph.simulation.reactive import ReactiveConfig
from impactgraph.simulation.schemas import EntryPoint
from .limits import heavy
from .state import MAX_STORED, RESULTS, _bundle

router = APIRouter(prefix="/api/ml", tags=["ml"])
MAX_RECORDS = 2000


class AttackInjection(BaseModel):
    component_id: str
    category: str
    intensity: Optional[float] = Field(None, ge=0, le=1)


class GenerateRequest(BaseModel):
    seed: int = Field(7, ge=0)
    windows: int = Field(1, ge=1, le=10)
    attacks: list[AttackInjection] = Field(default_factory=list, max_length=100)
    random_attacks: int = Field(0, ge=0, le=20)
    components: Optional[list[str]] = Field(None, max_length=500)


class RecordsRequest(BaseModel):
    records: list[TelemetryRecord] = Field(..., min_length=1, max_length=MAX_RECORDS)


class AlertGenRequest(RecordsRequest):
    min_confidence: float = Field(A.DEFAULT_MIN_CONFIDENCE, ge=0, le=1)


class TrainRequest(BaseModel):
    contamination: float = Field(M.DEFAULT_CONTAMINATION, gt=0, le=0.5)
    seed: int = Field(1234, ge=0)


class TriggerRequest(BaseModel):
    confirm: bool = Field(False, description="must be true: explicit user confirmation that the proposed scenario should be simulated")
    trials: int = Field(2000, ge=1, le=10000)
    seed: int = Field(42, ge=0)
    control_set: str = Field("baseline", pattern="^(none|baseline)$")
    extra_controls: list[str] = Field(default_factory=list)
    reactive: Optional[ReactiveConfig] = None


def _check(records):
    g = _bundle().graph
    bad = sorted({r.component_id for r in records if r.component_id not in g})
    if bad:
        raise HTTPException(422, f"Unknown component id(s): {bad[:5]}")
    return g


def _models(g):
    return M.load_models(g, auto_train=True)


@router.get("/models/status")
def models_status():
    return M.status()


@router.post("/models/train")
def models_train(req: TrainRequest):
    """Retrain both models on freshly generated SYNTHETIC data (optional contamination assumption for Isolation Forest)."""
    meta = M.train_models(_bundle().graph, seed=req.seed, contamination=req.contamination)
    return {"trained": True, "contamination": meta["contamination"], "metrics": meta["metrics"], "train_seconds": meta["train_seconds"]}


@router.post("/telemetry/generate")
def telemetry_generate(req: GenerateRequest):
    try:
        recs = generate_telemetry(_bundle().graph, req.seed, req.windows, [a.model_dump() for a in req.attacks], req.random_attacks, req.components)
    except ValueError as e:
        raise HTTPException(422, str(e))
    return {"synthetic": True, "note": "SYNTHETIC telemetry; synthetic_ground_truth is the generator's label, shown for evaluation only",
            "count": len(recs), "attack_categories": ATTACK_CLASSES, "records": [r.model_dump(mode="json") for r in recs]}


@router.post("/detect")
def detect(req: RecordsRequest):
    g = _check(req.records)
    res = M.detect(_models(g), req.records, g)
    return {"model": "IsolationForest", "count": len(res), "flagged": sum(r["anomaly_flag"] for r in res), "results": res}


@router.post("/classify")
def classify(req: RecordsRequest):
    g = _check(req.records)
    res = M.classify(_models(g), req.records, g)
    return {"model": "RandomForestClassifier", "count": len(res), "results": res}


@router.post("/alerts/generate")
def alerts_generate(req: AlertGenRequest):
    """Run both models and store alerts for records that are anomalous or classified as an attack. Alerts only PROPOSE scenarios."""
    g = _check(req.records)
    b = _models(g)
    det, cls = M.detect(b, req.records, g), M.classify(b, req.records, g)
    out = []
    for d, c in zip(det, cls):
        if d["anomaly_flag"] or c["predicted_attack_category"] != "normal":
            out.append(A.store(A.build_alert(g, d, c, req.min_confidence)))
    out.sort(key=lambda a: -a["anomaly_score"])
    return {"records_evaluated": len(req.records), "alerts_created": len(out), "alerts": out}


@router.get("/alerts")
def alerts_list():
    return list(reversed(A.ALERTS.values()))


@router.delete("/alerts")
def alerts_clear(confirm: bool = False):
    if not confirm:
        raise HTTPException(400, "This clears all stored ML alerts. Repeat with ?confirm=true to proceed.")
    n = len(A.ALERTS)
    A.ALERTS.clear()
    return {"cleared": n}


@router.post("/alerts/{alert_id}/trigger")
def alert_trigger(alert_id: str, req: TriggerRequest):
    """User-confirmed trigger: runs the EXISTING Monte Carlo engine for the alert's recommended scenario.

    Entry point = the alerted component, with the scenario's own configured initial probability for that component
    (or the mean of the scenario's entry probabilities if the component is not a listed entry). ML confidence is never used."""
    al = A.ALERTS.get(alert_id)
    if al is None:
        raise HTTPException(404, "Alert not found")
    if not req.confirm:
        raise HTTPException(400, "Explicit confirmation required: resend with confirm=true after reviewing the alert")
    if not al["recommended_scenario"]:
        raise HTTPException(409, f"No scenario can be triggered from this alert: {al['trigger_reason']}")
    b = _bundle()
    sc = get_scenario(b.dataset, al["recommended_scenario"])
    p = {e.node: e.initial_probability for e in sc.entry_points}
    p0 = p.get(al["component_id"], sum(p.values()) / len(p))
    cfg = SimulationConfig(scenario_id=sc.id, trials=req.trials, seed=req.seed, control_set=req.control_set,
                           extra_controls=req.extra_controls, reactive=req.reactive,
                           entry_override=[EntryPoint(node=al["component_id"], initial_probability=p0,
                                                      rationale=f"ML alert {alert_id} (user-confirmed); probability from scenario definition, not ML confidence")])
    try:
        with heavy():
            res = run_simulation(b.graph, sc, cfg).model_dump(mode="json")
    except ValueError as e:
        raise HTTPException(422, str(e))
    RESULTS[res["simulation_id"]] = res
    RESULTS.move_to_end(res["simulation_id"])
    while len(RESULTS) > MAX_STORED:
        RESULTS.popitem(last=False)
    al["status"], al["simulation_id"] = "confirmed_simulated", res["simulation_id"]
    s = res["summary"]
    return {"alert": al, "simulation_id": res["simulation_id"], "scenario_id": sc.id, "entry_point": {"node": al["component_id"], "initial_probability": p0},
            "summary": {k: s[k] for k in ("expected_compromised_components", "probability_reach_critical_asset", "expected_impact_score")}}

# ImpactGraph — Live Demo Script (final, frozen build)

> Say this first: the campus network is **synthetic** (not RVCE infrastructure); every probability, control effectiveness, delay and cost is a
> **hypothetical modelling assumption**; the ML models are trained **only on synthetic telemetry** (UNSW-NB15 / CICIDS2017 were not used) and their metrics come
> from a held-out *synthetic* test set. Nothing on screen is a measured real-world likelihood.

## 0. Startup (do this before the audience arrives)

First make sure no stale server holds the ports (an old backend answering 404 here is stale code):

```powershell
curl http://127.0.0.1:8000/api/ml/models/status
```

Terminal 1 — backend (http://127.0.0.1:8000):

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m uvicorn impactgraph.api.main:app --port 8000
```

Terminal 2 — frontend (http://localhost:5173):

```powershell
cd frontend
npm install
npm run dev
```

Optional dry run of the whole sequence through the API (resets, runs, restores the baseline; two consecutive runs gave identical results):

```powershell
python scripts/demo_walkthrough.py http://127.0.0.1:8000
```

Sidebar must show **clean baseline** (122 nodes / 583 edges). ML models train automatically (~3 s) the first time the ML page is used (or press *Train / load models*).

## Reset (any time, nothing is deleted without confirmation)
UI sidebar **Reset demo state…** (also clears ML alerts) · CLI `python -m impactgraph.cli sbom-reset --yes` · API `DELETE /api/sboms?confirm=true`, `/api/simulations?confirm=true`, `/api/ml/alerts?confirm=true`.

## The 15-step sequence (~9 minutes; skip steps 14–15 detail for a 6–7 minute version)

| # | Page | Action | Genuine result (seed 42, 2,000 trials unless noted) |
|---|---|---|---|
| 1 | sidebar | Reset demo state… | graph returns to 122 nodes / 583 relationships |
| 2 | Network Explorer | zone filter, search "database", click a critical node | 14 zones; details card on selection |
| 3 | Attack Simulator | scenario *Compromised student device*, baseline controls → Run | — |
| 4 | Attack Simulator / Explorer overlay | read results; in Explorer pick the run under **Overlay** | expected compromised **12.19**, P(critical asset) **40.0%**, impact **83.0**; highest-probability non-entry nodes: Student AP academic 69.9%, Student AP hostel 67.5%, Student WLC 49.4% |
| 5 | Supply Chain | **Import sample SBOM** (Node.js student portal) | graph 122→**172** nodes, 583→**718** edges |
| 6 | Attack Simulator | scenario *dependency compromise*, entry `pkg-npm-qs-6-7-0`, p0 = 1 | expected compromised **2.99**, P(critical) **8.6%**; express 37.1%, body-parser 28.7%, faculty portal 9.1%, student portal 7.9% |
| 7 | Mitigation & Risk | reactive containment, delays 2 / 1 / 1 | student scenario expected compromised 12.19 → **8.57**; detection step 2, containment effective step 4; already-compromised nodes stay compromised |
| 8 | ML Detection | open page, *Train / load models* if prompted | Isolation Forest F1 0.858 (FPR 5.4%), Random Forest macro-F1 0.911 — **synthetic held-out** |
| 9 | ML Detection | preset *Student BYOD endpoint compromise*, seed 7 → **Generate telemetry** | 157 synthetic records (this graph has the SBOM nodes) |
| 10 | ML Detection | **Run anomaly detection**, **Run attack classification** | `stu-ep-byod` anomaly score 0.627, `suspicious_student_endpoint`, confidence 100% |
| 11 | ML Detection | **Generate alerts**, inspect the table | 8 alerts: 1 true detection + 7 false alerts on normal components; false ones recommend **no** scenario (low confidence or component type does not fit) — say this out loud |
| 12 | ML Detection | **Review…** the `stu-ep-byod` alert, tick the confirmation box | launch is disabled until confirmed; calling the API without `confirm` returns 400 |
| 13 | ML Detection | **Launch Monte Carlo simulation** | `sc-student-device`, entry p0 = 0.8 (the scenario's own value, not ML confidence): expected compromised **7.76**, P(critical) **24.4%**, impact **52.5** |
| 14 | Mitigation & Risk | scenario student device → compare strategies, control ranking | top controls by impact reduction: *Segment student and lab networks* 50.0 (cost 4), *Segment core services and databases* 41.4 (cost 4), *Targeted emergency containment* 26.6 (cost 2) |
| 15 | Mitigation & Risk | read five-strategy table; try the inadmissible cut | impact none **127.3**, baseline **83.0**, preventive **15.9**, reactive **51.4**, combined **15.5** → risk reduction 0 / 35 / 87 / 60 / 88 %; a mass network cut is refused with an explanation (hard continuity rules broken) |

Note on step 4 vs 13: step 13 starts from a *single confirmed entry point* (stu-ep-byod, p0 0.8) rather than the scenario's three entry points, so its numbers differ from step 4 by design.

## What to say about the assumptions
- **Propagation:** each relationship has a hypothetical transition probability; one attack hop = one step; controls scale them (residual risk 1 − Π(1 − eᵢ)). See `docs/SIMULATION_MODEL.md`.
- **Vulnerable ≠ compromised:** a package is only an entry point when you (or a confirmed scenario) make it one.
- **Confidence intervals** show Monte Carlo sampling error only.
- **ML is a front-end, not an oracle:** alerts are suspicions; nothing is marked compromised, the user confirms, and ML scores never become propagation probabilities.
- **ML limits:** same generator and same 122 node ids in train and test; Random Forest also sees the node class (see `docs/ML_DETECTION.md`).
- **Future work needing real RVCE data:** RVCE adapter, real telemetry, calibration, unseen-component ML evaluation.

## Closing
Press **Reset demo state…** (graph back to 107 nodes). Evidence: `docs/FINAL_TEST_REPORT.md`; automated rehearsal: `cd frontend; npm run smoke -- http://localhost:5173` (86 checks).

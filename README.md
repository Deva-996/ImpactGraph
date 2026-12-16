# ImpactGraph

Graph-based cybersecurity simulation platform for a college network and its third-party dependencies:
model the infrastructure, simulate internal and supply-chain attacks (Monte Carlo), quantify blast radius,
and compare preventive/reactive mitigations. See [CLAUDE.md](CLAUDE.md) and [docs/PROJECT_SPEC.md](docs/PROJECT_SPEC.md).

> **All bundled data is SYNTHETIC and HYPOTHETICAL. It is not RVCE infrastructure.** Probabilities and control
> effectiveness values are modelling assumptions, not measurements.

**Status:** prototype, Milestone 8 (explainable attack analysis + hardening; see [docs/EXPLAINABILITY.md](docs/EXPLAINABILITY.md)); 9 attack scenarios; 268 backend tests. Milestone 7 was the release freeze (86 browser smoke checks). Milestones 1-6 done (M6 = ML anomaly detection + attack classification feeding alerts into the existing scenarios, see [docs/ML_DETECTION.md](docs/ML_DETECTION.md); trained on SYNTHETIC data only). Earlier: Milestones 1-5 (M5 = validation, reset, demo; see [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md), [docs/FINAL_TEST_REPORT.md](docs/FINAL_TEST_REPORT.md), [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md)); Milestones 1-3: foundation, 4 attack scenarios, Monte Carlo engine, CycloneDX SBOM import, time-based reactive
containment, availability/continuity analysis and five-strategy mitigation comparison (see
[docs/SIMULATION_MODEL.md](docs/SIMULATION_MODEL.md)), plus Milestone 4: a React + Vite + TypeScript + Cytoscape.js dashboard in
`frontend/` (see [frontend/README.md](frontend/README.md) and [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md)).

**New to the project?** Read the [team guide (PDF)](docs/ImpactGraph_Team_Guide.pdf): setup, architecture, the campus model, all scenarios with current results, decision support and limitations.

## Setup (Windows PowerShell, Python 3.10+)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run

```powershell
# tests
python -m pytest -q

# print a summary of the synthetic graph + continuity checks
python -m impactgraph.cli

# scenarios, simulation (2,000 trials default, up to 10,000), before/after comparison, benchmark
python -m impactgraph.cli scenarios
python -m impactgraph.cli simulate sc-student-device --trials 2000 --seed 42 --controls baseline --json out.json
python -m impactgraph.cli simulate sc-vendor-compromise --extra ctl-vendor-restriction ctl-mfa-vpn
python -m impactgraph.cli compare sc-dependency-compromise
python -m impactgraph.cli benchmark --reactive

# SBOM import (CycloneDX JSON), imported packages become part of the graph; set IMPACTGRAPH_DATA_DIR to choose the store
python -m impactgraph.cli sbom-import impactgraph/data/sboms/sample_nodejs_student_portal.cdx.json --app app-student-portal
python -m impactgraph.cli sbom-list
python -m impactgraph.cli simulate sc-dependency-compromise --entry pkg-npm-qs-6-7-0:1.0 --reactive

# reactive containment + five-strategy mitigation comparison (none / baseline / preventive / reactive / combined)
python -m impactgraph.cli simulate sc-student-device --reactive --detection-delay 2 --response-delay 1
python -m impactgraph.cli mitigate sc-student-device --rank-controls

# API (docs at http://127.0.0.1:8000/docs)
python -m uvicorn impactgraph.api.main:app --reload
```

Endpoints: `GET /health`, `/api/dataset`, `/api/graph`, `/api/nodes/{id}`, `/api/continuity`, `/api/scenarios`, `/api/scenarios/{id}`,
`/api/controls`, `POST /api/simulations/run`, `GET /api/simulations/{id}`, `POST /api/simulations/compare`,
`POST /api/sboms/upload`, `GET /api/sboms`, `GET /api/sboms/{id}`, `DELETE /api/sboms/{id}`, `POST /api/mitigations/compare`,
`POST /api/mitigations/admissibility`, `GET /api/reactive-actions`, `POST /api/explain`.
Example body: `{"scenario_id": "sc-student-device", "trials": 2000, "seed": 42, "control_set": "baseline", "extra_controls": []}`.

## Run the dashboard (two terminals)

```powershell
# terminal 1 - API (http://127.0.0.1:8000)
cd backend
python -m uvicorn impactgraph.api.main:app --port 8000

# terminal 2 - frontend (http://localhost:5173, proxies /api to the backend)
cd frontend
npm install        # first time only
npm run dev
```

Production-style build: `npm run build` then `npm run preview` (port 4173). Set `IMPACTGRAPH_API` to point the dev/preview proxy at another backend URL.

## Reset to the clean 122-node baseline

UI: sidebar **Reset demo state...** (asks for confirmation). CLI: `python -m impactgraph.cli sbom-reset` (lists) / `--yes` (removes).
API: `DELETE /api/sboms?confirm=true` and `DELETE /api/simulations?confirm=true`. Nothing is removed without confirmation.
Browser smoke test: `cd frontend; npm run smoke -- http://localhost:5173` (needs Edge/Chrome; set `BROWSER` to its path if not auto-found).

## Attack scenarios

| id | entry points | what it shows |
|---|---|---|
| `sc-student-device` | student laptops, mobiles, BYOD | internal endpoint pivot |
| `sc-faculty-credential` | faculty devices (stolen credentials, no malware) | credential replay |
| `sc-dependency-compromise` | vulnerable / malicious packages | software supply chain |
| `sc-vendor-compromise` | IT, ERP, library, payment, SMS vendors and APIs | third-party access |
| `sc-lab-workstation` | CSE, ECE, Mechanical, Civil, Boeing, Samsung lab PCs | managed, domain-joined endpoint pivot |
| `sc-iot-device` | hostel biometric terminals, rooftop solar inverters | unmanaged IoT foothold on the building network |
| `sc-iot-vendor-cloud` | bus GPS tracking cloud, solar monitoring cloud | vendor firmware push / third-party script in the website |
| `sc-assessment-platform` | QuiKLRN | tampered marks flowing into SAP results |
| `sc-bank-fee-api` | Kotak fee API, fee payment page, corporate banking portal, branch ATM/card machines, bank-side account | forged payments into SAP, malicious payment page reaching students, malicious statements to the finance office, branch devices pivoting on the college LAN |

All entry probabilities and conditions are hypothetical assumptions (`scripts/generate_scenarios.py`).

The simulator's headline figures average over **all** trials, including those where no entry point was compromised. Scenarios with
low entry probabilities (bank, QuiKLRN, IoT clouds) therefore look small; the **"If the attack starts"** strip shows the same metrics over
only the trials where the attack started (`summary.given_attack_started`).

## Explainable decision support (Milestone 8)

Dashboard: **Attack Simulator**. After a run, the **Operator decision support** panel explains the run for a human operator. It covers
why the attack started (entry points, weak points), how it spreads (hop by hop: inherited access vs vulnerability vs missing controls),
and why each link in the containment plan should be cut. Each link is re-simulated cut, with the same seed; the panel reports what that
protects, the paired evidence, and a priority order that keeps every essential-service rule intact. It also lists the attack routes the
plan does not cover and the links that must not be cut. The operator ticks the links to cut, tests that decision in the engine, and
exports a decision record. API: `POST /api/explain` (`review_links` = the plan's links). No language model is involved; every figure is
reproducible. See [docs/EXPLAINABILITY.md](docs/EXPLAINABILITY.md).

## Limits and hardening

Simulation-class endpoints run at most `IMPACTGRAPH_MAX_HEAVY` (default 2) at a time; extra requests get HTTP 429. Request bodies over
`IMPACTGRAPH_MAX_UPLOAD_BYTES` (default 10 MB) get HTTP 413. SBOMs over `IMPACTGRAPH_MAX_SBOM_COMPONENTS` (default 5000) are rejected.
Trained model files are loaded only when their `.sha256` sidecar (written at save time) matches. Older model files without one are
discarded and retrained automatically.

## ML detection (Milestone 6)

Needs `scikit-learn` and `joblib` (in `requirements.txt`). Models train automatically on first use (~3 s) into `backend/model_store/`.
Dashboard: **ML Detection** page (generate synthetic telemetry -> detect -> classify -> alerts -> confirm -> Monte Carlo). API: `/api/ml/*`.

## Demo / verification commands

```powershell
# API-level run of the 15-step demonstration (resets state first, restores the 122-node baseline at the end)
python scripts/demo_walkthrough.py http://127.0.0.1:8000
# browser smoke suite (needs Edge/Chrome; backend + frontend running)
cd frontend; npm run smoke -- http://localhost:5173
```
Exact presentation sequence: [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md). Test evidence: [docs/FINAL_TEST_REPORT.md](docs/FINAL_TEST_REPORT.md).
Before demoing, make sure no stale server holds :8000/:5173 (`curl http://127.0.0.1:8000/api/ml/models/status` must not return 404).

## Layout

```
backend/impactgraph/
  models/        Pydantic normalized schema (nodes, relationships, zones, controls, continuity rules)
  adapters/      DatasetAdapter contract; synthetic_campus adapter; RVCE adapter placeholder
  data/synthetic_campus/   JSON fixtures (metadata, zones, nodes, relationships, controls, continuity_rules)
  graph/         NetworkX MultiDiGraph builder, validation, queries
  simulation/    scenarios -> transition layer -> Monte Carlo engine, metrics, comparison
  sbom/          CycloneDX parser, importer, local store
  continuity/    configurable essential-service-flow checker + admissibility guard
  api/           FastAPI foundation
backend/tests/   pytest suite
frontend/        React + Vite + TypeScript dashboard (Cytoscape.js, Recharts)
scripts/generate_synthetic_campus.py   authoring helper that regenerates the fixtures
scripts/generate_sample_sboms.py       writes the 2 hand-authored sample SBOMs (Syft layout)
```

Switching datasets: implement a `DatasetAdapter` returning a `NormalizedDataset` (see `adapters/rvce.py` for the
contract); graph construction, validation and continuity checks need no changes.

## Public dataset ML mode (UNSW-NB15)
Optional: download the official UNSW-NB15 training/testing CSVs into `backend/data_public/unsw_nb15/` and train from the ML Detection page (tab "Public dataset"). See `docs/PUBLIC_DATASET_UNSW_NB15.md`. The files are not in the repository.

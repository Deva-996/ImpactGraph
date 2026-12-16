# Implementation Status (updated 2026-12-14, Milestone 8)

## Completed - Milestone 8: Explainable attack analysis + hardening (see docs/EXPLAINABILITY.md)
- `simulation/explain.py`: hop attribution (inherited access vs vulnerability vs controls), link usage from recorded attack paths,
  same-seed counterfactual link cuts, continuity-checked greedy cut-set, leave-one-out contribution, residual paths, "in practice" hints
- API `POST /api/explain` (plan-review mode via `review_links`); **Operator decision support** panel inside the Attack Simulator:
  why the attack started, how it spreads, why cut each containment-plan link (damage share, what it protects, paired evidence,
  priority order, trade-off), uncovered routes, must-not-cut links, operator checklist + "Test my decision" + JSON decision record,
  "Cuts (decision)" graph view. (An earlier standalone Explain page was folded into the simulator.)
- Hardening: concurrency limit on simulation endpoints (HTTP 429), request-body size cap (HTTP 413), SBOM component cap,
  SBOM id validation on file lookups, SHA-256 integrity sidecar for joblib model files (unsigned files are never unpickled)
- Frontend pages code-split with React.lazy (initial bundle ≈ 1 MB -> 165 kB)
- Tests: `test_explain.py` (faithfulness: re-simulation reproduces every "after" number; hop factors recompose hop probability;
  rejected links really violate continuity; determinism; a bottleneck toy graph; plan-review mode; damage share), `test_hardening.py`.
  268 backend tests passing.
- Not done: browser smoke suite not extended to the decision-support panel; Docker Compose still not provided.


## Completed - Milestone 1: Foundation
- Project structure, git repo, requirements, pytest config
- Pydantic normalized schema (10 node types, 11 relationship types, zones, controls, vulnerabilities, continuity rules)
- Dataset adapter contract + `synthetic_campus` adapter; `rvce` adapter placeholder (contract documented, not implemented)
- Synthetic campus fixtures (v1.1): 122 nodes, 583 directed relationships, 16 zones, 30 controls (6 baseline, 24 candidate), 10 continuity rules.
  v1.1 adds 12 campus systems named by the team, without changing any existing node or relationship: Boeing and Samsung lab
  workstations (Computer Labs), hostel biometric devices, bus GPS trackers and rooftop solar inverters (new zone *Campus IoT & Building
  Systems*), QuiKLRN assessments, bus-tracking and solar-monitoring vendor clouds (Cloud Services), SAP fees/results + SAP database,
  Kotak Bank with its fee-collection API, fee payment page, corporate banking portal and on-campus branch devices (ATM, card machines; new zone *On-campus Bank Branch*). Their attributes, device counts and two `SYN-*` vulnerabilities are hypothetical.
- NetworkX MultiDiGraph builder with zone/cross-zone/control annotations and dataset fingerprint
- Validation (duplicates, missing refs, invalid types/relationships, dependency definitions, cycles, control/rule targets)
- Continuity checker with hypothetical-removal support
- Read-only FastAPI endpoints + CLI summary
- 39 foundation tests

## Completed - Milestone 2: Scenarios + Monte Carlo engine (see docs/SIMULATION_MODEL.md)
- Scenario schema + 9 scenarios in `scenarios.json`: student device, faculty credential, dependency, vendor/API, and (v1.1, new entry
  points) lab workstation, campus IoT device, IoT vendor cloud, online assessment platform (QuiKLRN), on-campus bank systems (Kotak).
  v1.1 also adds 3 candidate controls: IoT segmentation, IoT quarantine (reactive), SaaS/bank integration block (reactive), bank branch network separation.
  Simulator shows "If the attack starts" figures (`summary.given_attack_started`) next to the all-trials averages.
  Finding: the SaaS/bank block is too late as *reactive* containment (QuiKLRN -> SAP is the first hop, before detection); it only helps as an up-front cut.
- Attack-transition layer with explicit direction semantics (e.g. package -> consumer reversal), permission/precondition/network-path checks
- Transparent probability model (preconditions, vulnerability noisy-OR uplift, residual-risk control combination)
- Custom NumPy Monte Carlo (live-edge/independent cascade), seeds, common random numbers, 2,000 default / 10,000 max trials
- Metrics: per-node P (+CI), blast radius, critical-asset reach, ranked paths, impact/risk (kept separate), zones, visualization overlay
- Before/after comparison (`compare`), what-if relationship cuts
- API: /api/scenarios, /api/controls, POST /api/simulations/run, GET /api/simulations/{id}, POST /api/simulations/compare
- CLI: summary, scenarios, simulate, compare, benchmark
- 88 tests passing (39 foundation + 49 new); benchmark 2,000 trials in 0.07-0.15 s, 10,000 in 0.4-0.7 s on the dev machine

## Completed - Milestone 3: SBOM ingestion + complete mitigation engine (see docs/SIMULATION_MODEL.md sections 9-14)
- CycloneDX 1.4-1.6 JSON import: validation, PURL canonicalisation, direct/transitive classification, nested components, duplicates,
  unresolved/invalid relationships, supplied-vulnerability metadata only, association with a college application,
  duplicate-import prevention, local persistence, merge into the normalized graph (consumer -> package; package -> consumer propagation)
- 2 sample SBOMs (Syft layout, hand-authored - Syft unavailable), generator script
- Time-based reactive containment: 5 steps, configurable delays/effectiveness/trigger/scope, 5 containment actions,
  paired counterfactual, sample timeline
- Continuity guard (hard rules, essential relationships, <=50% network cut) and a separate availability analysis
- Five-strategy mitigation comparison with paired seeds, transparent ranking (impact, cost, ops, Pareto), per-control marginal ranking
- API: POST /api/sboms/upload, GET /api/sboms[/{id}], DELETE, POST /api/mitigations/compare, /api/mitigations/admissibility,
  GET /api/reactive-actions; reactive/entry_override/enforce_continuity on /api/simulations/run
- CLI: sbom-import, sbom-list, mitigate, simulate --reactive/--entry, benchmark --reactive
- 167 tests passing at the end of Milestone 3 (88 pre-existing unchanged + 79 new); time-model benchmark in docs/BENCHMARK_MILESTONE3.txt
- Found and fixed while testing: the continuity guard did not enforce the "<=50% of network connections" limit while compiling
  containment actions (only when evaluating); it now does

## Completed - Milestone 4: Frontend dashboard (frontend/, see frontend/README.md)
- React + Vite + TypeScript + Cytoscape.js + Recharts; typed API client; loading/error/empty states on every page
- Overview, Network Explorer (zone compound nodes, 11 distinct edge styles, search/filter/inspect), Attack Simulator (all config incl. reactive + entry
  override, risk-state/heat/trial-replay/attack-path overlays from real results), Supply Chain (sample import, upload, tree, network highlight,
  package -> application propagation via a real simulation), Mitigation & Risk (five-strategy comparison, charts, per-control effects,
  containment actions with continuity reasons, admissibility tester)
- Backend additions only for the UI: CORS, GET /api/simulations, GET /api/sboms/samples, POST /api/sboms/import-sample (+2 tests; 169 backend tests pass)
- Verified by driving the running app in a browser; no frontend unit-test suite yet

## Completed - Milestone 5: Final integration, validation and demo preparation
- Clean-clone validation (pip install, pytest, npm install, build, preview, proxy, CORS for any loopback port).
- Explicit reset: `DELETE /api/sboms?confirm=true`, `DELETE /api/simulations?confirm=true`, CLI `sbom-reset [--yes]`, UI "Reset demo state...".
- `GET /api/simulations` (run list); Explorer propagation overlay from stored backend runs; aspect-aware graph layout.
- Browser smoke + accuracy suite: `cd frontend; npm run smoke -- http://localhost:5173` (74 checks; needs local Edge/Chrome).
- Docs: DEMO_SCRIPT.md, FINAL_TEST_REPORT.md, KNOWN_LIMITATIONS.md. Backend tests: 172 passing.

## Completed - Milestone 6: ML detection and alert integration (docs/ML_DETECTION.md)
- `backend/impactgraph/ml/`: synthetic telemetry generator, feature validation/preprocessing, Isolation Forest, Random Forest, persistence, alert schema + scenario mapping.
- `/api/ml/*` endpoints; user-confirmed alert -> existing Monte Carlo trigger; **ML Detection** dashboard page.
- Tests: 201 backend (172 existing + 29 ML); browser smoke 86 (74 existing + 12 ML). Public datasets NOT used (synthetic only, labelled).

## Completed - Milestone 7: Release freeze (validation only, no new features)
- Re-verified from a clean tree (9d1eb65): 201 backend tests, `tsc --noEmit`, production build, 86/86 browser smoke checks on a freshly started backend/frontend (new ports, empty data/model dirs).
- `scripts/demo_walkthrough.py`: 15-step demonstration through the API; two consecutive runs produced identical results.
- Docs reconciled (README, PROJECT_SPEC, SIMULATION_MODEL, ML_DETECTION, DEMO_SCRIPT, KNOWN_LIMITATIONS, FINAL_TEST_REPORT).

## Not started (next milestones)
1. Sensitivity analysis over assumed probabilities; calibration notes
2. Frontend automated tests, code-splitting (bundle ~1 MB), Docker Compose
3. Docker Compose, SQLite persistence (optional; SBOMs currently persist as JSON files)
4. Optional vulnerability feed (OSV) adapter; VEX/reachability-aware dependency probabilities

## Limitations / open items
- Time model is coarse (1 hop = 1 step); detection is a deterministic trigger + assumed probability (SIMULATION_MODEL.md sections 9, 14)
- Sample SBOMs are hand-authored, not scanner output; imported-package hop probability (0.30) is one global assumption
- Simulation results are held in memory only; SBOM imports persist as JSON under IMPACTGRAPH_DATA_DIR (no SQLite yet)
- Greedy admissible cuts are order dependent (deterministic) and not guaranteed maximal
- Edge probabilities and control effectiveness are unvalidated assumptions.
- Topology hairpin paths (see PROJECT_SPEC limitations) rely on ACL controls to be suppressed in simulation.
- RVCE adapter awaits approved, sanitized data.
- All simulation outputs derive from hypothetical assumptions; none are measured real-world probabilities.

## Post-freeze UI design pass
- Frontend restyled (warm light theme, OKLCH tokens, Inter + JetBrains Mono self-hosted, single teal accent, 36px controls, quiet motion). Visual layer only: backend, API client, page logic and class names untouched; `@fontsource-variable/inter` and `@fontsource-variable/jetbrains-mono` added as frontend dependencies.
- Verified: `tsc --noEmit` clean, production build OK, browser smoke 86/86 on a fresh stack. See `frontend/README.md` (Design system).

## Post-freeze: UNSW-NB15 public dataset mode (2026-12-06)
- Added a separate public ML mode (`backend/impactgraph/ml_public/`, `/api/ml/public/*`, "Public dataset (UNSW-NB15)" tab). Official train/test partition used in full (175,341 / 82,332 rows), SHA-256 verified before training, preprocessing fitted on train only, IF on benign train flows, RF on the 10 real categories. Synthetic ML, Monte Carlo, SBOM and mitigation code untouched; CICIDS2017 not used.
- Measured on the held-out UNSW test partition: RF accuracy 0.722, macro-F1 0.511; IF F1 0.596, ROC-AUC 0.820. Weak classes (Analysis, Backdoor, DoS) and an 8,541-row train/test duplicate overlap are disclosed in `docs/PUBLIC_DATASET_UNSW_NB15.md`.
- Public alerts are replays of held-out flows; no campus-scenario mapping; the analyst picks scenario and entry and must confirm; ML confidence is never a propagation probability.
- Verified: backend 231 passed (201 + 30 new), `tsc` clean, production build OK, browser smoke 101/101 (86 + 15 public checks).
- Not done: CICIDS2017 (deliberately deferred), flow-to-component mapping.

# ImpactGraph Project Specification (Foundation Milestone)

Source of truth for priorities: [CLAUDE.md](../CLAUDE.md). The `references/` documents (Handbook v2, Phase-1/2 decks)
describe an earlier pipeline/Colonial-style, ML-anomaly-detection framing; the revised college-cybersecurity requirements
supersede it. Reused ideas: directed dependency graph, zones, per-link probability assumptions, attack paths,
blast radius, "cut targeted links instead of full shutdown", and the honest-use rule (synthetic data, assumed probabilities).

## Architecture
```
Dataset source -> DatasetAdapter -> NormalizedDataset (Pydantic) -> validate_dataset -> build_graph (NetworkX MultiDiGraph)
                                                                   -> continuity checker (rules from data)
                                                                   -> [next] scenarios / Monte Carlo / mitigation / API / UI
```
Only the adapter layer knows about the source format.

## Normalized schema (`impactgraph/models/schema.py`)
- **Node**: `id` (stable kebab-case), `name`, `type`, `subtype`, `zone`, `criticality` 1-5, `attributes`, `vulnerabilities`,
  package fields (`purl`, `version`, `ecosystem`) for software dependencies, `synthetic`.
  Types: `infrastructure_asset, application, database, network_device, endpoint_group, vendor, api, cloud_service,
  software_dependency, external_network`.
- **Relationship** (directed, keyed by unique id): types `network_connection, access, authentication, data_access, hosted_on,
  service_dependency, trust, software_dependency, vendor_supplies, api_integration, management`; plus `permission`, `trust_level`,
  `requires` (conditions), `essential`, `dependency_scope` (direct/transitive), `assumed_propagation_probability`.
- **Zone** (`trust_level` 0-5), **SecurityControl** (type, preventive/detective/reactive, `deployed` baseline vs candidate,
  targets by node/zone/relationship, `assumed_effectiveness`), **ContinuityRule**, **Vulnerability** (synthetic `SYN-` ids),
  **DatasetMetadata**. `NormalizedDataset.fingerprint()` is a SHA-256 snapshot identifier.

### Edge direction semantics
- `network_connection`: permitted flow source -> target. Infrastructure links are modelled as two explicit directed edges;
  policy flows (e.g. firewall -> WAF, core -> perimeter egress) are one-way.
- `access/authentication/data_access/management/trust/api_integration`: source acts on / relies on target (trust: source vouches for target).
- `software_dependency`: **consumer -> package** (and package -> package for transitive). Supply-chain compromise propagates
  *against* this direction (package to consumers). A vulnerable or even compromised package only *exposes* its consumers.
- `vendor_supplies`: vendor -> product/service/package it provides.

## Graph validation
Duplicate node/relationship/zone/control ids, missing node references, invalid node/relationship types, endpoint-type
compatibility matrix per relationship type, self-loops, unknown zones/control targets/rule selectors, package fields,
dependency scope rules and dependency cycles (errors); parallel duplicates, isolated nodes, unused packages (warnings).

## Continuity constraints
Defined in `continuity_rules.json` (data, not code). Kinds: `reachability` (sources must reach targets over allowed edge types)
and `required_dependencies` (essential edges of given types from selected nodes must survive). `check_continuity(graph, rules,
removed_edges, removed_nodes)` lets the future mitigation engine test hypothetical cuts.

## Synthetic dataset (`data/synthetic_campus`)
Hypothetical 119-node engineering college (v1.1 adds 12 systems named by the team; their attributes are hypothetical). All probabilities/effectiveness values are assumptions; vulnerability ids are `SYN-*`.
Hypothetical per-edge probabilities are placeholders to be documented/calibrated in the Monte Carlo milestone.

## Known modelling limitations
- Topology is directed but does not encode firewall rule detail; e.g. a graph path core -> perimeter -> WAF -> DMZ exists
  topologically and is expected to be suppressed by firewall-ACL controls in the simulation milestone.
- Edge probabilities are heuristic defaults (type x permission), not calibrated.

## Milestone 3 additions: SBOM ingestion, reactive containment, availability, mitigation comparison
Full model description: [SIMULATION_MODEL.md](SIMULATION_MODEL.md) sections 9-14.

**Modules added**
- `impactgraph/sbom/` - `parser.py` (CycloneDX 1.4-1.6 validation/normalisation), `importer.py` (merge into `NormalizedDataset`),
  `store.py` (local JSON persistence under `IMPACTGRAPH_DATA_DIR`), `models.py` (`NormalizedSBOM`, `ImportSummary`, `SBOMRecord`).
- `impactgraph/continuity/guard.py` - `evaluate_cut`, `ContinuityGuard` (hard-rule-preserving cut selection).
- `impactgraph/simulation/{reactive,availability,mitigation}.py`.
- `impactgraph/api/{state,schemas,routes_sbom,routes_mitigation}.py`.
- Samples: `data/sboms/sample_nodejs_student_portal.cdx.json`, `sample_python_exam_management.cdx.json` (hand-authored in Syft layout; helper `scripts/generate_sample_sboms.py`).

**Schema additions:** `SecurityControl.implementation_cost`, `operational_impact` (hypothetical); `SimulationConfig.reactive`,
`entry_override`, `enforce_continuity`; `SimulationResult.availability`, `reactive`.

**API (all new endpoints, existing ones unchanged)**
| endpoint | purpose |
|---|---|
| `POST /api/sboms/upload` `{bom, application_id?, filename?}` | validate + import + persist; returns `summary` (application, total_components, direct_dependencies, transitive_dependencies, vulnerability_findings, new_nodes, matched_components, invalid_relationships, unresolved_components, warnings) |
| `GET /api/sboms`, `GET /api/sboms/{id}`, `DELETE /api/sboms/{id}` | list / inspect / remove an import |
| `POST /api/simulations/run` | now accepts `reactive`, `entry_override`, `enforce_continuity`; returns `availability` and `reactive` blocks |
| `POST /api/simulations/compare` | unchanged (variants validated through `SimulationConfig`) |
| `POST /api/mitigations/compare` | five-strategy comparison (+ optional `rank_controls`) |
| `POST /api/mitigations/admissibility` | explained continuity verdict for a proposed cut |
| `GET /api/controls`, `GET /api/reactive-actions` | 26 dataset controls with cost/ops; the five containment actions |

Invalid input -> HTTP 422 with an explanation (invalid SBOM: `{"message", "errors": [...]}`); unknown scenario/SBOM -> 404.
There is no frontend upload screen yet (API/CLI only).

**CLI:** `sbom-import <file> [--app ID]`, `sbom-list`, `mitigate <scenario> [--rank-controls]`, `simulate ... --reactive --entry node:p`,
`benchmark --reactive`.

## Milestone 4 additions: frontend
`frontend/` (React + Vite + TypeScript, Cytoscape.js, Recharts). Six pages (five core + ML Detection from Milestone 6): Overview, Network Explorer, Attack Simulator, Supply Chain,
Mitigation & Risk, ML Detection. All data is fetched from the API above; extra read-only/convenience endpoints added: `GET /api/simulations`
(recent in-memory runs), `GET /api/sboms/samples`, `POST /api/sboms/import-sample`; CORS enabled for `http://localhost:5173|4173`.
See `frontend/README.md`.

## Milestones 5-7 additions
- **M5 (validation/demo):** explicit confirm-gated reset endpoints (`DELETE /api/sboms?confirm=true`, `DELETE /api/simulations?confirm=true`, CLI `sbom-reset`),
  CORS for any loopback port, Explorer propagation overlay from stored runs, browser smoke suite (`frontend/scripts/smoke.mjs`).
- **M6 (ML layer, [ML_DETECTION.md](ML_DETECTION.md)):** independent module `backend/impactgraph/ml/` (Isolation Forest + Random Forest on SYNTHETIC telemetry), alert
  schema, category -> existing-scenario mapping, `/api/ml/*` endpoints and the user-confirmed trigger into the unchanged Monte Carlo engine.
  This revises the original Phase-1 ML framing: ML is a *detection front-end* whose alerts propose scenarios; propagation probabilities stay
  model assumptions and are never derived from ML scores. UNSW-NB15 / CICIDS2017 were NOT used.
- **M7 (release freeze):** validation only; `scripts/demo_walkthrough.py` reproduces the 15-step demonstration through the API.

## What is real, what is assumed, what needs RVCE data
| Category | Content |
|---|---|
| Actual software functionality | graph build/validation, Monte Carlo engine, SBOM parsing/import, reactive containment, continuity guard, mitigation comparison, ML training/inference, alerting, dashboard |
| Synthetic data | the 119-node campus (and its edges, controls, scenarios), sample SBOMs, all ML telemetry |
| Hypothetical assumptions | edge/entry probabilities, control effectiveness/cost/operational impact, delays, impact weights, telemetry baselines and attack signatures |
| Held-out synthetic ML evaluation | all precision/recall/F1/AUC figures (same generator for train and test; not a benchmark) |
| Future work needing approved RVCE data | an RVCE `DatasetAdapter`, real telemetry/flow ingestion, calibration/validation of probabilities, evaluation on unseen real components |

# Known Limitations (Milestone 5)

- **Synthetic data only.** 119-node network and all probabilities/effectiveness/cost values are hypothetical assumptions; results are
  model outputs, not measured risk. No RVCE data is included.
- **Coarse time model.** 1 attack hop = 1 step; detection is a deterministic trigger (+ optional assumed probability). The ML detection (Milestone 6) only proposes alerts; it does not drive the time model.
- **Sampling error only.** Confidence intervals reflect Monte Carlo variance, not parameter uncertainty.
- **Results in memory.** Stored simulation runs live in the backend process and vanish on restart (SBOM imports persist as JSON
  under `IMPACTGRAPH_DATA_DIR`, default `backend/data_store`).
- **Sample SBOMs are hand-authored** in Syft/CycloneDX layout (Syft was not available); one dependency is intentionally unresolved.
  Vulnerability scanning (OSV) is not integrated.
- **Frontend bundle:** pages are code-split since Milestone 8 (initial chunk ≈ 165 kB); the Cytoscape and Recharts chunks are still ≈ 400–460 kB each and load with the first page that needs them.
- **Backend-unavailable state** was verified by request interception in the browser smoke test, not by killing a live backend.
- **Smoke test needs a local Edge/Chrome** (puppeteer-core, no browser download); it is not part of the backend pytest suite.
- **Single user, no auth.** CORS is limited to loopback origins (plus `IMPACTGRAPH_CORS_ORIGINS`). Not hardened for deployment;
  Docker Compose is not yet provided.
- **Graph layout** is a zone-grouped preset layout, tuned for ≥1366×768; very small windows collapse panels instead of reflowing the graph.
- Stale `:8000`/`:5173` dev processes from earlier sessions can serve old code; stop them before the demo.

## ML detection (Milestone 6)
- Models are trained and evaluated on **synthetic** telemetry from one generator; reported metrics reflect the generator's assumptions, not real networks. UNSW-NB15 is used only in the separate public mode (docs/PUBLIC_DATASET_UNSW_NB15.md: flow features, not campus telemetry, modest RF macro-F1 0.511); CICIDS2017 was not used.
- Train and test share the same 119 node ids and the same generator; no unseen-node generalisation is measured. The Random Forest sees the node class, so it partly learns "which category fits which component".
- Isolation Forest flags ~5% of normal telemetry (by design of contamination = 0.05) and benign spikes; every alert needs human review. Weak (stealthy) attacks are missed (recall ~0.75-0.86).
- Alerts are stored in memory (lost on backend restart); trained models persist in `backend/model_store/`.
- Telemetry is one window per component (no time-series modelling); imported SBOM package nodes receive the "package" profile.
- joblib model files are pickle-based: only load files this application produced.

## Release-freeze notes (Milestone 7)
- **Stale dev servers:** an old backend may still listen on :8000 (this machine had one that returned 404 for `/api/ml/*`). Before the demo run
  `curl http://127.0.0.1:8000/api/ml/models/status`; a 404 means stale code, so stop that process (or use another port, e.g. `--port 8010` with `IMPACTGRAPH_API=http://127.0.0.1:8010`).
- The demo walkthrough script and smoke suite were verified on a freshly started backend/frontend on ports 8010/5180 with empty data and model directories.
- Real RVCE data would be required for: calibrated probabilities, real telemetry, unseen-node ML evaluation (see PROJECT_SPEC and ML_DETECTION).

## Explainability and hardening (Milestone 8)
- Explanations describe the simulation model, not a real network. The access/vulnerability split per hop is a proportional attribution of
  the noisy-OR, not a causal or Shapley decomposition.
- The recommended cut-set comes from a greedy heuristic over links seen in the baseline run (max 12 candidates, 4 cuts); it is not guaranteed minimal.
- "Cutting" a link is modelled as blocking every attack transition over it (p = 0) for the whole run; the "In practice" hints are fixed guidance text per relationship type.
- The 5 v1.1 scenarios (lab, IoT device, IoT vendor cloud, QuiKLRN, bank API) are not reachable from ML alerts: the ML classifier still has only the 4 original attack categories.
- The decision-support panel analyses the attack before containment. The reactive plan blocks its links only after detection, so the two sets of numbers answer different questions (both are shown).
- With a large containment plan (~140-200 links), only the top 20 plan links are re-simulated one by one; the rest are ranked by usage metrics only.
- The decision record is a local JSON download; it is not stored or signed by the server.
- The 413 body-size guard uses `Content-Length`; a chunked upload without that header is not size-checked before parsing.
- The model-file integrity check detects foreign or tampered files in the model directory. It does not stop an attacker who can write both
  the model and its `.sha256` sidecar.

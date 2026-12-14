# Explainable Attack Analysis (Milestone 8)

**Page:** dashboard → *Explain Attack*  ·  **API:** `POST /api/explain`  ·  **Code:** `backend/impactgraph/simulation/explain.py`

ImpactGraph answers two questions for any scenario:

1. **Why did the attack spread?** Where it started, which path it took, and what made each hop succeed.
2. **Why cut these specific links?** Which links the attack relies on, what happens if each is cut, and which small set of cuts
   contains the damage *without breaking essential campus services*.

No language model is involved. Every sentence is filled from numbers produced by the Monte Carlo engine, and every number can be
reproduced by re-running the simulation with the same seed (the test suite does exactly this in `tests/test_explain.py`).
All probabilities are HYPOTHETICAL model assumptions on the SYNTHETIC dataset.

## 1. Hop attribution: why a step succeeds

Each transition's probability is already a transparent product (see `docs/SIMULATION_MODEL.md`):

```
p_attack = 1 - (1 - p_access) * prod_i (1 - u_i)        p_access = base * P(preconditions)
p        = p_attack * prod_j (1 - eff_j)                 u_i = vulnerability uplift, eff_j = control effectiveness
```

For each hop the explanation reports:

| field | meaning |
|---|---|
| `legitimate_access_share` = p_access / p_attack | share of the attack's success that comes from access the attacker *inherits* (relationship type, permission, trust, dependency, preconditions) |
| `vulnerability_share` = 1 − access share | share that comes from vulnerabilities on the target (CVE-style IDs, CVSS band, public exploit) |
| `control_reduction` = 1 − prod(1 − eff_j) | fraction of the attack's chance removed by the controls that apply to this hop |
| `dominant_factor` | `legitimate access` or `vulnerability` (whichever share is ≥ 50%), or `blocked` |
| `unprotected` | no control applies to this hop |

This is a *proportional attribution* of a noisy-OR, stated as such. It is not a Shapley value.

## 2. Link usage: which links the attack relies on

The engine records, for every compromised node in every trial, the transition that compromised it. From that, the exact path to each
critical asset (criticality 5, or a scenario target) is reconstructed per trial.

* `critical_path_share`: fraction of the trials that reached a critical asset whose recorded path used the link.
* `traversal_share`: fraction of all trials in which the attacker moved over the link at all.
* The attack direction is reported separately from the stored edge direction. For example, a software dependency is stored as
  *application → package*, but the attacker moves *package → application*.

## 3. Counterfactual cuts: why cut these links

1. **Candidates:** the 12 links with the highest critical-path share (configurable via `max_candidates`).
2. **Solo cut:** each candidate is blocked (p = 0) and the scenario re-simulated **with the same seed**. Common random numbers mean every
   trial sees identical random draws, so the change is caused by the cut alone.
3. **Continuity check:** `evaluate_cut` tests every hard essential-service rule (e.g. *application → its required database*) and the
   "never disconnect more than 50% of the network" guard. A link that would help but breaks a rule is listed under *Effective links that
   must NOT be cut*, with the rule it would break.
4. **Greedy cut-set:** starting from no cuts, add the admissible link that removes the most remaining expected impact. Re-check continuity
   for the whole set at every step. Stop after 4 cuts (`max_cuts`) or when a further cut removes < 1% of the baseline expected impact.
5. **Leave-one-out:** each chosen link is removed from the final set to show how much impact would return without it. A value near zero
   means it is redundant with the other cuts.
6. **Residual risk:** the top paths still open after all cuts. Address these with preventive/reactive controls on the Mitigation page.

Each recommended cut also carries an *In practice* hint: what "cutting" that relationship type means operationally (a firewall rule, revoking
a vendor's management channel, replacing a package, removing an SSO trust). This hint is fixed guidance text by relationship type, not a model
output.

## Request

```json
POST /api/explain
{"scenario_id": "sc-dependency-compromise", "trials": 2000, "seed": 42, "control_set": "baseline", "max_cuts": 4, "max_candidates": 12}
```

The response contains `headline`, `baseline`, `why_attack` (`summary`, `entry_points`, `attack_paths[].hops[]`, `unprotected_weak_points`),
`link_analysis.links[]`, `recommended_cuts[]`, `after_cuts` (metrics, continuity verdict, residual paths), `not_cut[]`, `method`, `caveats`.
Runtime: about 2–4 s at 2,000 trials on the dev machine (the baseline, up to 12 solo cuts, and up to 4 × 12 greedy evaluations).

## Limitations

* Greedy search is a heuristic. It does not guarantee the smallest cut-set.
* Only links the attacker actually used in the baseline run are candidates.
* Cutting a link is modelled as p = 0 for every attack transition over it. Real-world partial restrictions are better modelled as controls.
* The access/vulnerability split is a proportional attribution, not a causal decomposition.

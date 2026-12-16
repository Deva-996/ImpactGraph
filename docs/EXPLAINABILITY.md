# Explainable Attack Analysis and Operator Decision Support (Milestone 8)

**Where:** dashboard → *Attack Simulator* → after a run, the **Operator decision support** panel (below the "links to cut" alert)
· **API:** `POST /api/explain` · **Code:** `backend/impactgraph/simulation/explain.py`, `frontend/src/components/DecisionSupport.tsx`

ImpactGraph does not act on its own. It gives a human operator the information to decide which links to cut. For the run just
simulated (same scenario, seed, controls and entry points), the panel answers:

1. **Why did the attack spread?** Where it started, which path it took, and what made each hop succeed.
2. **Why cut these specific links?** For the links the simulator's containment plan proposes to cut: which ones the attacker actually
   relied on, what each one protects, the evidence, and a priority order. Plus the attack routes the plan does *not* cut, and the links
   that must not be cut because essential services depend on them.
3. **What happens with the operator's own choice?** The operator ticks the links to cut, tests that selection in the engine, and exports a
   JSON decision record (system recommendation, the operator's selection, rejected recommendations, note, tested outcome).

### Panel tabs
| tab | content |
|---|---|
| 1 · Why the attack started | entry points and their probabilities, summary, unprotected weak points |
| 2 · How it spreads | the most frequent attack paths, hop by hop: success probability, inherited access vs vulnerability, controls, explanation; "Show on graph" |
| 3 · Why cut these links | priority-ordered cuts with reasoning, what each protects, paired evidence, trade-off (containment action, operational impact); other plan links; plan links never used; routes the plan does NOT cut; links that must NOT be cut; residual risk |
| 4 · Your decision | checklist (priority cuts pre-ticked), operator note, *Test my decision* (continuity check + same-seed simulation, compared with no cuts / full reactive plan / system priority cuts), *Export decision record* |
| How this is computed | method and caveats |

With reactive containment **off** there is no plan; the panel then explains the cuts the system itself would suggest.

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
* `impact_share`: share of all simulated damage (criticality-weighted compromises summed over trials) whose attack path crossed the link.
  Candidates are ranked by this.
* A network connection can matter more than its `impact_share` suggests. Other attack steps (trust, access, management hops) need a
  network path through it, so cutting it also blocks those. The explanation says so when the counterfactual effect exceeds the damage
  share.
* The attack direction is reported separately from the stored edge direction. For example, a software dependency is stored as
  *application → package*, but the attacker moves *package → application*.

## 3. Counterfactual cuts: why cut these links

1. **Candidates:** without a plan, the 12 links with the highest damage share (`max_candidates`). With a plan (`review_links`, the
   simulator's containment links), the plan links the attacker used: the top ones by damage share, plus the most-used network
   connections (20 in the simulator panel); the rest are listed with their usage metrics. Up to 5 links the attacker relied on that
   are *not* in the plan are evaluated too and reported as uncovered routes.
2. **Solo cut:** each candidate is blocked (p = 0) and the scenario re-simulated **with the same seed**. Common random numbers mean every
   trial sees identical random draws, so the change is caused by the cut alone. Reported per link: what it protects (the 3 components
   with the largest criticality-weighted drop in compromise probability), and paired evidence (in how many of the identical trials the cut
   prevented at least one compromise, and in how many it made things worse, which is always 0 under this model).
3. **Essential links are never cut:** a link flagged `essential` in the dataset (e.g. student Wi-Fi authentication, SSO directory
   lookups) is listed under "must NOT be cut", even where no continuity rule covers it.
4. **Continuity check:** `evaluate_cut` tests every hard essential-service rule (e.g. *application → its required database*) and the
   "never disconnect more than 50% of the network" guard. A link that would help but breaks a rule is listed under *Effective links that
   must NOT be cut*, with the rule it would break.
5. **Greedy cut-set (priority order):** starting from no cuts, add the admissible link that removes the most remaining expected impact.
   Re-check continuity for the whole set at every step. Stop after `max_cuts` (4 by default, 6 in the simulator panel) or when a further
   cut removes < 1% of the baseline expected impact. Gains are evaluated lazily: a link's earlier gain is used as an upper bound and
   recomputed only when it could win. With redundant routes this is a heuristic, like greedy itself.
6. **Leave-one-out:** each chosen link is removed from the final set to show how much impact would return without it. A value near zero
   means it is redundant with the other cuts.
7. **Residual risk:** the top paths still open after all cuts. Address these with preventive/reactive controls on the Mitigation page.

Each recommended cut also carries an *In practice* hint: what "cutting" that relationship type means operationally (a firewall rule, revoking
a vendor's management channel, replacing a package, removing an SSO trust). This hint is fixed guidance text by relationship type, not a model
output.

## Request

```json
POST /api/explain
{"scenario_id": "sc-dependency-compromise", "trials": 2000, "seed": 42, "control_set": "baseline", "extra_controls": [],
 "entry_override": null, "max_cuts": 6, "max_candidates": 20, "review_links": ["<relationship id>", "..."]}
```

The response contains `headline`, `baseline`, `why_attack` (`summary`, `entry_points`, `attack_paths[].hops[]`, `unprotected_weak_points`),
`link_analysis.links[]`, `recommended_cuts[]`, `after_cuts` (metrics, continuity verdict, residual paths), `not_cut[]`,
`review` (`links_in_plan`, `used_by_attacker`, `unused_by_attacker`, `not_evaluated`, `not_in_plan`), `method`, `caveats`.
Runtime: about 2–3 s at 2,000 trials on the dev machine.

**Explanation vs containment plan:** the explanation analyses the attack *before* containment and blocks a link for the whole run. The
reactive plan blocks its links only after detection + response delays. So a few links cut up front can beat the full plan (e.g. student
device: 6 priority cuts give 11% critical-asset reach vs 37% for the 188-link reactive plan). The decision tab shows both side by side.

## Limitations

* Greedy search is a heuristic. It does not guarantee the smallest cut-set.
* Only links the attacker actually used in the baseline run are candidates.
* Cutting a link is modelled as p = 0 for every attack transition over it. Real-world partial restrictions are better modelled as controls.
* The access/vulnerability split is a proportional attribution, not a causal decomposition.

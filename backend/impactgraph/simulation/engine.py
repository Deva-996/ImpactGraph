"""Monte Carlo attack-propagation engine.

Model (independent-cascade / live-edge formulation).  Per trial:
  1. Each entry point k is compromised iff U_k < p0_k (Bernoulli).
  2. Every attack transition t gets an independent uniform U_t; the transition is *live* iff U_t < p_t.
  3. The compromised set is everything reachable from compromised entries over live transitions
     (BFS in deterministic order; each node is compromised at most once so cycles terminate).
Each (trial, transition) draw is made whether or not it is ever used, and the draw layout depends only
on the structural transition table.  Two runs with the same seed therefore use *common random numbers*
and a control set that lowers p_t can only shrink the compromised set trial by trial (fair comparison).
"""
from __future__ import annotations

import hashlib
import time
from collections import Counter

import networkx as nx
import numpy as np

from impactgraph.models import AttackScenario

from .schemas import DEFAULT_IMPACT_WEIGHTS, NodeResult, PathResult, SimulationConfig, SimulationResult
from impactgraph.continuity import evaluate_cut

from .availability import availability_analysis, reactive_report
from .reactive import compile_actions, containment_vector, trigger_node_mask
from .transitions import (build_transition_table, compute_probabilities, entry_probability, resolve_controls)

CHUNK = 500


class RawRun:
    """Per-trial arrays plus compiled model; used for metrics and paired comparison."""

    def __init__(self, **kw):
        self.__dict__.update(kw)


def get_scenario(g_or_ds, scenario_id: str) -> AttackScenario:
    for s in g_or_ds.scenarios:
        if s.id == scenario_id:
            return s
    raise KeyError(f"Unknown scenario '{scenario_id}'")


def simulate_raw(g: nx.MultiDiGraph, sc: AttackScenario, cfg: SimulationConfig) -> RawRun:
    t0 = time.perf_counter()
    if cfg.entry_override:
        sc = sc.model_copy(update={"entry_points": cfg.entry_override})
        bad = [e.node for e in sc.entry_points if e.node not in g or g.nodes[e.node]["type"] not in {str(t) for t in sc.applicable_node_types}]
        if bad:
            raise ValueError(f"entry_override nodes unknown or not applicable: {bad}")
    blocked = frozenset(cfg.blocked_relationships)
    all_keys = {k for *_, k in g.edges(keys=True)}
    unknown = [b for b in blocked if b not in all_keys]
    if unknown:
        raise ValueError(f"Unknown relationship id(s) to block: {unknown}")
    if cfg.enforce_continuity and blocked:
        verdict = evaluate_cut(g, g.graph.get("continuity_rules", []), blocked)
        if not verdict.admissible:
            raise ValueError("Inadmissible mitigation (continuity): " + verdict.explanation)
    node_ids = sorted(g.nodes)
    nidx = {n: i for i, n in enumerate(node_ids)}
    N = len(node_ids)
    table = build_transition_table(g, sc)
    active, ignored = resolve_controls(g, sc, cfg.control_set, cfg.extra_controls)
    p_t, expl = compute_probabilities(g, sc, table, active, blocked)
    E, K = len(table), len(sc.entry_points)

    entries = []
    for ep in sorted(sc.entry_points, key=lambda e: e.node):
        p0, used = entry_probability(g, sc, ep.node, ep.initial_probability, active)
        entries.append((nidx[ep.node], ep.node, ep.initial_probability, p0, used))
    p_entry = np.array([e[3] for e in entries])
    p_arr = np.array(p_t)
    out = [[] for _ in range(N)]
    for t in table:
        out[nidx[t.src]].append((t.idx, nidx[t.dst]))
    for lst in out:
        lst.sort(key=lambda x: (node_ids[x[1]], x[0]))  # deterministic traversal order

    rc = cfg.reactive
    actions, p_post, trig_mask, delays = [], None, None, None
    if rc is not None:
        actions = compile_actions(g, table, rc)
        c_vec = np.array(containment_vector(E, actions))
        p_post = p_arr * (1 - c_vec)
        tm = trigger_node_mask(g, node_ids, rc.trigger)
        trig_mask = tm
        delays = rc.detection_delay + rc.response_delay + rc.isolation_delay
        det_rng = np.random.default_rng([cfg.seed, 7919])  # separate stream: reactive runs keep the same attack draws

    comp = np.zeros((cfg.trials, N), dtype=bool)
    par = np.full((cfg.trials, N), -1, dtype=np.int32)
    depth = np.full((cfg.trials, N), -1, dtype=np.int16)
    trig_step = np.full(cfg.trials, -1, dtype=np.int32)
    detected = np.zeros(cfg.trials, dtype=bool)
    rng = np.random.default_rng(cfg.seed)
    setup = time.perf_counter() - t0
    t1 = time.perf_counter()
    done = 0
    while done < cfg.trials:
        n = min(CHUNK, cfg.trials - done)
        U = rng.random((n, K + E))
        live_all = (U[:, K:] < p_arr).tolist()
        live_post_all = (U[:, K:] < p_post).tolist() if rc is not None else None
        det_all = (det_rng.random(n) < rc.detection_probability).tolist() if rc is not None else None
        ent_all = (U[:, :K] < p_entry).tolist()
        for r in range(n):
            tr = done + r
            live_pre, ent = live_all[r], ent_all[r]
            seen = {}
            level = []
            for k, hit in enumerate(ent):
                if hit and entries[k][0] not in seen:
                    seen[entries[k][0]] = (-1, 0)
                    level.append(entries[k][0])
            order = []
            d, tau, cum, te = 0, None, 0, None
            while level:
                order.extend(level)
                if rc is not None and tau is None:
                    cum += len(level)
                    if trig_mask is not None:
                        hit = any(trig_mask[x] for x in level)
                    elif rc.trigger.type == "compromise_count":
                        hit = cum >= rc.trigger.count
                    else:
                        hit = True
                    if hit:
                        tau = d
                        te = tau + delays
                        trig_step[tr] = tau
                        detected[tr] = det_all[r]
                live = live_post_all[r] if (tau is not None and detected[tr] and d + 1 >= te) else live_pre
                nxt = []
                for node in level:
                    for tidx, dst in out[node]:
                        if dst not in seen and live[tidx]:
                            seen[dst] = (tidx, d + 1)
                            nxt.append(dst)
                level = nxt
                d += 1
            if order:
                comp[tr, order] = True
                par[tr, order] = [seen[q][0] for q in order]
                depth[tr, order] = [seen[q][1] for q in order]
        done += n
    trials_s = time.perf_counter() - t1
    return RawRun(g=g, sc=sc, cfg=cfg, node_ids=node_ids, nidx=nidx, table=table, p_t=p_arr, expl=expl, active=active,
                  ignored=ignored, entries=entries, comp=comp, par=par, depth=depth, setup_s=setup, trials_s=trials_s,
                  actions=actions, trig_step=trig_step, detected=detected, p_post=p_post)


def _wilson(k: np.ndarray, n: int, z: float = 1.96):
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return np.clip(c - h, 0, 1), np.clip(c + h, 0, 1)


def _path(raw: RawRun, tr: int, node: int):
    """Reconstruct the recorded attack path (list of transition idx) to ``node`` in trial ``tr``."""
    steps = []
    while raw.par[tr, node] >= 0:
        t = raw.table[raw.par[tr, node]]
        steps.append(t.idx)
        node = raw.nidx[t.src]
    return tuple(reversed(steps))


def _given_started(entry_ok, comp, crit, per_trial_n, per_trial_impact, raw: RawRun, T: int) -> dict:
    """Metrics over only the trials in which at least one entry point was compromised ("if the attack starts").

    The headline figures average over all trials, including those where no entry point was compromised (zero damage);
    for scenarios with low entry probabilities these conditional figures show how bad an attack is once it happens.
    """
    k = int(entry_ok.sum())
    if k == 0:
        return {"trials": 0, "fraction_of_trials": 0.0, "expected_compromised_components": None,
                "expected_compromised_excluding_entries": None, "probability_reach_critical_asset": None,
                "expected_impact_score": None}
    idx = np.flatnonzero(entry_ok)
    own_entries = np.array([sum(1 for e in raw.entries if comp[tr, e[0]] and raw.par[tr, e[0]] == -1) for tr in idx])
    return {
        "trials": k, "fraction_of_trials": k / T,
        "expected_compromised_components": float(per_trial_n[idx].mean()),
        "expected_compromised_excluding_entries": float((per_trial_n[idx] - own_entries).mean()),
        "probability_reach_critical_asset": float(comp[idx][:, crit].any(1).mean()) if crit.any() else 0.0,
        "expected_impact_score": float(per_trial_impact[idx].mean()),
        "definition": "averages over the trials in which at least one entry point was compromised",
    }


def summarize(raw: RawRun) -> SimulationResult:
    g, sc, cfg, comp, par = raw.g, raw.sc, raw.cfg, raw.comp, raw.par
    T, N = comp.shape
    ids = raw.node_ids
    weights_cfg = cfg.impact_weights or DEFAULT_IMPACT_WEIGHTS
    nd = [g.nodes[n] for n in ids]
    applicable = {str(t) for t in sc.applicable_node_types}
    w = np.array([weights_cfg.get(d["criticality"], DEFAULT_IMPACT_WEIGHTS[d["criticality"]]) for d in nd])
    elig = np.array([d["type"] in applicable for d in nd])
    dev = np.array([d["attributes"].get("device_count", 0) for d in nd], dtype=float)
    has_dev = dev > 0

    counts = comp.sum(0)
    prob = counts / T
    lo, hi = _wilson(counts, T)
    per_trial_n = comp.sum(1)
    per_trial_impact = comp @ w
    per_trial_dev = comp @ dev
    entry_ok = np.zeros(T, dtype=bool)
    for e in raw.entries:
        entry_ok |= comp[:, e[0]] & (raw.par[:, e[0]] == -1)
    any_entry = entry_ok.sum()

    crit = np.array([d["criticality"] >= cfg.critical_threshold and d["type"] in applicable for d in nd])
    non_entry_crit = crit
    p_any_crit = float(comp[:, crit].any(1).mean()) if crit.any() else 0.0
    entry_nodes = {e[1] for e in raw.entries}

    # dominant parents + mean depth
    tcount = np.bincount(par[par >= 0], minlength=len(raw.table)) if len(raw.table) else np.zeros(0, int)
    node_res = []
    for i, n in enumerate(ids):
        dp = None
        if counts[i]:
            col = par[:, i][par[:, i] >= 0]
            if col.size:
                bc = np.bincount(col, minlength=len(raw.table))
                ti = int(bc.argmax())
                dp = {"transition": raw.table[ti].id, "from": raw.table[ti].src, "share": float(bc[ti] / counts[i])}
        md = float(raw.depth[:, i][comp[:, i]].mean()) if counts[i] else None
        node_res.append(NodeResult(
            id=n, name=nd[i]["name"], type=nd[i]["type"], zone=nd[i]["zone"], criticality=nd[i]["criticality"],
            is_entry=n in entry_nodes, compromise_probability=float(prob[i]), ci95_low=float(lo[i]), ci95_high=float(hi[i]),
            impact_weight=float(w[i]), risk_contribution=float(prob[i] * w[i]),
            expected_devices_affected=float(prob[i] * dev[i]) if has_dev[i] else None, mean_hop_depth=md, dominant_parent=dp))

    # attack paths to target assets
    targets = [t for t in sc.target_assets if t in raw.nidx]
    path_counter: Counter = Counter()
    per_target: dict[str, Counter] = {t: Counter() for t in targets}
    for t_node in targets:
        ti = raw.nidx[t_node]
        for tr in np.nonzero(comp[:, ti])[0]:
            p = _path(raw, int(tr), ti)
            path_counter[(t_node, p)] += 1
            per_target[t_node][p] += 1

    def mk(rank, target, p, freq):
        steps = [{"transition": raw.table[i].id, "edge_id": raw.table[i].edge_key, "rel_type": raw.table[i].rel_type,
                  "direction": raw.table[i].direction, "from": raw.table[i].src, "to": raw.table[i].dst,
                  "hop_probability": float(raw.p_t[i])} for i in p]
        nodes = ([steps[0]["from"]] + [s["to"] for s in steps]) if steps else [target]
        tot = int(counts[raw.nidx[target]])
        return PathResult(rank=rank, target=target, frequency=freq, probability=freq / T,
                          share_of_target_compromises=freq / tot if tot else 0.0, hops=len(steps), nodes=nodes, steps=steps)

    ranked = sorted(path_counter.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))
    top = [mk(i + 1, tg, p, f) for i, ((tg, p), f) in enumerate(ranked[:cfg.top_paths])]
    best = []
    for tg in targets:
        if per_target[tg]:
            p, f = sorted(per_target[tg].items(), key=lambda kv: (-kv[1], kv[0]))[0]
            best.append(mk(len(best) + 1, tg, p, f))

    # zones / types
    zones = []
    for zid, z in g.graph["zones"].items():
        zi = [i for i, d in enumerate(nd) if d["zone"] == zid]
        zones.append({"zone": zid, "name": z["name"], "nodes": len(zi),
                      "expected_compromised": float(counts[zi].sum() / T),
                      "probability_any_compromised": float(comp[:, zi].any(1).mean())})
    zone_idx = [[i for i, d in enumerate(nd) if d["zone"] == z["zone"]] for z in zones]
    zr = np.stack([comp[:, zi].any(1) for zi in zone_idx], 1).sum(1) if zone_idx else np.zeros(T)
    types = Counter()
    for i, d in enumerate(nd):
        types[d["type"]] += float(prob[i])

    def stats(a):
        a = np.asarray(a, dtype=float)
        return {"mean": float(a.mean()), "std": float(a.std()), "min": float(a.min()), "median": float(np.median(a)),
                "p95": float(np.percentile(a, 95)), "max": float(a.max())}
    hit = per_trial_n > 0
    hist = np.bincount(per_trial_n)
    blast = {
        "components_per_trial": stats(per_trial_n),
        "components_per_trial_given_entry_compromised": stats(per_trial_n[hit]) if hit.any() else None,
        "impact_weighted_per_trial": stats(per_trial_impact),
        "zones_reached_per_trial": stats(zr),
        "max_hop_depth": stats(raw.depth.max(1)),
        "histogram_components": {int(k): int(v) for k, v in enumerate(hist) if v},
        "definition": "blast radius = number of logical components compromised in a trial (entry points included)",
    }
    total_w = float(w[elig].sum())
    exp_impact = float(per_trial_impact.mean())
    crit_nodes = [i for i in range(N) if crit[i]]
    summary = {
        "trials": T, "seed": cfg.seed,
        "probability_any_entry_compromised": float(any_entry / T),
        "expected_compromised_components": float(per_trial_n.mean()),
        "expected_compromised_excluding_entries": float(np.mean(per_trial_n - np.array(
            [sum(1 for e in raw.entries if comp[tr, e[0]] and par[tr, e[0]] == -1) for tr in range(T)]))),
        "expected_devices_affected": float(per_trial_dev.mean()),
        "device_counts_note": "sum of attributes.device_count over compromised endpoint groups (group size is an upper bound: a group is 'compromised' when it is reached, not every device in it)",
        "probability_reach_critical_asset": p_any_crit,
        "expected_critical_assets_compromised": float(comp[:, crit].sum(1).mean()) if crit.any() else 0.0,
        "expected_impact_score": exp_impact,
        "max_possible_impact_score": total_w,
        "expected_impact_fraction": exp_impact / total_w if total_w else 0.0,
        "risk_definition": "per-node risk_contribution = P(compromise) x impact_weight; sum over nodes equals expected_impact_score. Probability, impact weight and risk are reported separately.",
        "impact_weights_hypothetical": {str(k): v for k, v in weights_cfg.items()},
        "expected_compromised_by_type": {k: round(v, 6) for k, v in sorted(types.items())},
        "given_attack_started": _given_started(entry_ok, comp, crit, per_trial_n, per_trial_impact, raw, T),
    }
    crit_assets = {"threshold": cfg.critical_threshold, "probability_any": p_any_crit,
                   "per_asset": {ids[i]: float(prob[i]) for i in crit_nodes},
                   "target_assets": {t: float(prob[raw.nidx[t]]) for t in targets}}

    # visualization overlay (traversal direction), real frequencies from parent edges
    used = tcount
    vis_edges = []
    for t in raw.table:
        if used[t.idx] > 0 or cfg.include_all_transitions:
            vis_edges.append({"id": t.id, "edge_id": t.edge_key, "source": t.src, "target": t.dst, "rel_type": t.rel_type,
                              "direction": t.direction, "hop_probability": float(raw.p_t[t.idx]),
                              "traversal_frequency": float(used[t.idx] / T)})
    vis_nodes = [{"id": n.id, "compromise_probability": n.compromise_probability, "is_entry": n.is_entry,
                  "zone": n.zone, "type": n.type} for n in node_res if n.compromise_probability > 0 or n.is_entry]
    samples = []
    for tr in np.nonzero(hit)[0][:cfg.record_trials]:
        order = sorted(np.nonzero(comp[tr])[0], key=lambda i: (raw.depth[tr, i], ids[i]))
        ev = []
        for i in order:
            pi = par[tr, i]
            ev.append({"step": int(raw.depth[tr, i]), "node": ids[i],
                       "via": None if pi < 0 else {"transition": raw.table[pi].id, "from": raw.table[pi].src,
                                                  "rel_type": raw.table[pi].rel_type}})
        samples.append({"trial": int(tr), "compromised_count": int(per_trial_n[tr]), "events": ev})
    vis = {"nodes": vis_nodes, "edges": vis_edges, "sample_trials": samples}

    scen = {"id": sc.id, "name": sc.name, "category": sc.category, "description": sc.description,
            "entry_points": [{"node": e[1], "initial_probability": e[2], "effective_initial_probability": e[3],
                              "controls": e[4]} for e in raw.entries]}
    controls = {"control_set": cfg.control_set, "extra_controls": cfg.extra_controls,
                "applied": [{"id": c["id"], "type": c["type"], "assumed_effectiveness": c["assumed_effectiveness"]} for c in raw.active],
                "ignored": raw.ignored, "blocked_relationships": cfg.blocked_relationships,
                "combination_rule": "residual risk: product over applicable controls of (1 - effectiveness)"}
    ds_info = {"dataset_id": g.graph["dataset_id"], "version": g.graph["dataset_version"],
               "synthetic": g.graph["synthetic"], "fingerprint": g.graph["fingerprint"]}
    if cfg.include_all_transitions:
        vis["transition_explanations"] = [{"id": t.id, **raw.expl[t.idx], "p": float(raw.p_t[t.idx])} for t in raw.table]
    sid = hashlib.sha256((ds_info["fingerprint"] + cfg.model_dump_json(exclude={"record_trials", "top_paths", "include_all_transitions"})).encode()).hexdigest()[:16]
    total = raw.setup_s + raw.trials_s
    return SimulationResult(
        simulation_id=sid, scenario=scen, config=cfg, dataset=ds_info, controls=controls, summary=summary,
        blast_radius=blast, critical_assets=crit_assets, zones=zones, nodes=node_res, top_paths=top, best_path_per_target=best,
        visualization=vis, availability=availability_analysis(raw), reactive=reactive_report(raw),
        timing={"setup_seconds": raw.setup_s, "trials_seconds": raw.trials_s, "total_seconds": total,
                "ms_per_trial": raw.trials_s / T * 1000, "transitions": float(len(raw.table))})


def run_simulation(g: nx.MultiDiGraph, scenario: AttackScenario, cfg: SimulationConfig) -> SimulationResult:
    return summarize(simulate_raw(g, scenario, cfg))

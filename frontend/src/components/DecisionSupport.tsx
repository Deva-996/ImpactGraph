import { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import type { Admissibility, ExplainResult, PathResult, SimRequest, SimResult, XHop, XLink, XPath } from "../api/types";
import { INK } from "../theme";
import { Card, Empty, ErrorBox, Spinner, Stat, Tabs, num, pct, useAction, useAsync } from "./ui";

/** Operator decision support for the Attack Simulator.
 *
 *  The simulator proposes links to cut (the reactive containment plan). This panel explains, for the SAME configuration:
 *  why the attack started, how it spreads hop by hop, why each proposed link matters (same-seed counterfactual re-simulation),
 *  which links must not be cut, and which attack routes the plan leaves open. The operator then picks the links to cut,
 *  tests that decision in the engine, and exports a decision record. The system never applies anything itself.
 *  Every number comes from the backend (POST /api/explain, /api/simulations/run, /api/mitigations/admissibility). */

const rel = (t: string) => t.replace(/_/g, " ");
const STATUS: Record<string, [string, string]> = {
  candidate: ["ok", "effective · allowed"], rejected_continuity: ["bad", "breaks an essential service"], rejected_essential: ["bad", "essential service link"], no_effect: ["", "no effect alone"],
};

export function toPathResult(p: XPath, trials: number): PathResult {
  return {
    rank: 0, target: p.target, frequency: Math.round(p.probability * trials), probability: p.probability,
    share_of_target_compromises: p.share_of_target_compromises, hops: p.hops.length, nodes: p.nodes,
    steps: p.hops.map((h) => ({ transition: h.transition, edge_id: h.edge_id, rel_type: h.rel_type, direction: h.direction, from: h.from, to: h.to, hop_probability: h.hop_probability })),
  };
}

interface Props {
  res: SimResult; req: SimRequest;
  onShowPath: (p: PathResult) => void; onShowCuts: (edgeIds: string[]) => void; onPick: (edgeId: string) => void;
}

export default function DecisionSupport({ res, req, onShowPath, onShowCuts, onPick }: Props) {
  // the simulator's own containment plan: every relationship a reactive action proposes to block, and which action blocks it
  const plan = useMemo(() => {
    const by = new Map<string, { names: string[]; ops: number; cost: number }>();
    for (const a of res.reactive?.actions ?? []) for (const id of a.blocked_relationships) {
      const cur = by.get(id) ?? { names: [], ops: 0, cost: 0 };
      cur.names.push(a.name); cur.ops = Math.max(cur.ops, a.operational_impact); cur.cost = Math.max(cur.cost, a.implementation_cost);
      by.set(id, cur);
    }
    return by;
  }, [res]);
  const hasPlan = !!res.reactive;
  const ex = useAsync<ExplainResult>(() => api.explain({
    scenario_id: req.scenario_id, trials: Math.max(100, req.trials), seed: req.seed, control_set: req.control_set,
    extra_controls: req.extra_controls, entry_override: req.entry_override ?? null,
    review_links: hasPlan ? [...plan.keys()] : null, max_candidates: 20, max_cuts: 6,
  }), [res.simulation_id]);
  const [tab, setTab] = useState<"why" | "spread" | "cuts" | "decide" | "method">("why");
  useEffect(() => { setTab("why"); }, [res.simulation_id]);

  return (
    <Card className="decision" title={<>Operator decision support <span className="tag acc">explainable</span></>}
      right={<span className="faint">The system recommends and explains; <b>you decide</b> what to cut.</span>}>
      {ex.loading && <Spinner label="Explaining this run: re-simulating each proposed cut with the same seed (a few seconds)…" />}
      {ex.error != null && <ErrorBox error={ex.error} onRetry={ex.reload} />}
      {ex.data && !ex.loading && <Body x={ex.data} res={res} req={req} plan={plan} hasPlan={hasPlan} tab={tab} setTab={setTab}
        onShowPath={onShowPath} onShowCuts={onShowCuts} onPick={onPick} />}
    </Card>
  );
}

type Plan = Map<string, { names: string[]; ops: number; cost: number }>;

function Body({ x, res, req, plan, hasPlan, tab, setTab, onShowPath, onShowCuts, onPick }: {
  x: ExplainResult; res: SimResult; req: SimRequest; plan: Plan; hasPlan: boolean; tab: string; setTab: (t: any) => void;
} & Omit<Props, "res" | "req">) {
  const a = x.after_cuts;
  return <div className="col" style={{ gap: 10 }}>
    <div style={{ borderLeft: `4px solid ${INK.accent}`, paddingLeft: 10 }}><b>{x.headline}</b>
      {!hasPlan && <div className="faint" style={{ marginTop: 4 }}>Reactive containment is off, so there is no containment plan to review. The links below are the ones the
        system itself would suggest cutting. Turn containment on to have this panel explain the plan's own links.</div>}
      {req.trials < 100 && <div className="faint">The explanation uses 100 trials (the minimum for stable counterfactuals); this run used {req.trials}.</div>}</div>
    <div className="grid g4">
      <Stat label="P(critical asset reached)" value={<>{pct(x.baseline.probability_reach_critical, 0)} → <span style={{ color: INK.ok }}>{pct(a.probability_reach_critical, 0)}</span></>} sub="no cuts → top-priority cuts" />
      <Stat label="Expected impact" value={<>{num(x.baseline.expected_impact, 1)} → <span style={{ color: INK.ok }}>{num(a.expected_impact, 1)}</span></>} sub={`${pct(a.impact_reduction_fraction, 0)} lower with ${a.relationships_cut.length} cut${a.relationships_cut.length === 1 ? "" : "s"}`} />
      <Stat label="Plan links the attacker used" value={hasPlan ? `${x.review.used_by_attacker} / ${x.review.links_in_plan}` : "–"} sub={hasPlan ? `${x.review.unused_by_attacker.length} never used in this run` : "no plan (containment off)"} />
      <Stat label="Essential services" value={a.continuity.admissible ? "preserved" : "AT RISK"} sub={`${a.continuity.hard_rules_satisfied}/${a.continuity.hard_rules_total} hard rules · ${a.continuity.legitimate_paths_preserved}/${a.continuity.legitimate_paths_total} legitimate paths`} />
    </div>
    <Tabs tabs={[["why", "1 · Why the attack started"], ["spread", "2 · How it spreads"], ["cuts", "3 · Why cut these links"], ["decide", "4 · Your decision"], ["method", "How this is computed"]]} value={tab as any} onChange={setTab} />
    {tab === "why" && <Why x={x} />}
    {tab === "spread" && <Spread x={x} onShowPath={(p) => onShowPath(toPathResult(p, x.config.trials))} />}
    {tab === "cuts" && <Cuts x={x} plan={plan} hasPlan={hasPlan} onShowCuts={onShowCuts} onPick={onPick} />}
    {tab === "decide" && <Decide x={x} res={res} req={req} plan={plan} onShowCuts={onShowCuts} />}
    {tab === "method" && <div className="col">
      <ol style={{ paddingLeft: 18, margin: 0 }}>{x.method.map((m, i) => <li key={i} style={{ marginBottom: 4 }}>{m}</li>)}</ol>
      <div><b>Caveats</b><ul style={{ paddingLeft: 18, margin: "4px 0" }}>{x.caveats.map((m, i) => <li key={i}>{m}</li>)}
        <li>The explanation analyses the attack <i>before</i> containment, and a cut blocks the link for the whole run. The containment plan
          above blocks links only after detection, so its numbers differ.</li></ul></div>
      <div className="faint">{x.config.trials} trials · seed {x.config.seed} · controls {x.config.control_set}. The same settings reproduce the same explanation.</div>
    </div>}
  </div>;
}

function Why({ x }: { x: ExplainResult }) {
  const w = x.why_attack;
  return <div className="col" style={{ gap: 10 }}>
    <ul style={{ margin: 0, paddingLeft: 18 }}>{w.summary.map((s, i) => <li key={i} style={{ marginBottom: 4 }}>{s}</li>)}</ul>
    <div><b>Where it starts</b>
      <table><thead><tr><th>Entry point</th><th>Zone</th><th className="num">Initial</th><th className="num">After controls</th><th>Explanation</th></tr></thead><tbody>
        {w.entry_points.map((e) => <tr key={e.node}><td><b>{e.name}</b></td><td>{e.zone}</td><td className="num">{pct(e.initial_probability, 0)}</td>
          <td className="num">{pct(e.effective_probability, 0)}</td><td className="faint">{e.explanation}</td></tr>)}</tbody></table></div>
    <div><b>Weak points it exploits (most-used links with no security control)</b>
      {w.unprotected_weak_points.length ? <table><thead><tr><th>Link (attack direction)</th><th>Type</th><th className="num">Used in trials</th><th className="num">Share of damage</th><th className="num">Hop P</th><th>Main driver</th></tr></thead><tbody>
        {w.unprotected_weak_points.map((p) => <tr key={p.edge_id}><td><b>{p.attack_from_name}</b> → <b>{p.attack_to_name}</b></td><td>{rel(p.rel_type)}</td>
          <td className="num">{pct(p.traversal_share, 0)}</td><td className="num">{pct(p.impact_share, 0)}</td><td className="num">{pct(p.hop_probability, 0)}</td><td>{p.dominant_factor}</td></tr>)}</tbody></table>
        : <div className="faint">Every link the attacker used has at least one control.</div>}</div>
  </div>;
}

function AttrBar({ h }: { h: XHop }) {
  return <div title={`inherited access ${pct(h.attribution.legitimate_access_share, 0)} · vulnerability ${pct(h.attribution.vulnerability_share, 0)}`}
    style={{ display: "flex", height: 8, borderRadius: 4, overflow: "hidden", background: "var(--inset)", minWidth: 110 }}>
    <div style={{ width: `${h.attribution.legitimate_access_share * 100}%`, background: INK.blue }} /><div style={{ width: `${h.attribution.vulnerability_share * 100}%`, background: INK.danger }} /></div>;
}

function Spread({ x, onShowPath }: { x: ExplainResult; onShowPath: (p: XPath) => void }) {
  const [i, setI] = useState(0);
  const p = x.why_attack.attack_paths[i];
  if (!p) return <Empty>No attack path reached a target asset in this run.</Empty>;
  return <div className="col" style={{ gap: 8 }}>
    <div className="row">{x.why_attack.attack_paths.map((q, k) => <button key={k} className={`btn small ${k === i ? "primary" : ""}`} onClick={() => setI(k)}>Path {k + 1} → {q.target_name} ({pct(q.probability, 1)})</button>)}
      <button className="btn small" onClick={() => onShowPath(p)}>Show on graph</button></div>
    <div>{p.narrative}</div>
    <div className="faint">Bar: <span style={{ color: INK.blue }}>■</span> access the attacker inherits (trust, permissions, dependencies) · <span style={{ color: INK.danger }}>■</span> a vulnerability on the target</div>
    <table><thead><tr><th>#</th><th>Hop</th><th className="num">P(success)</th><th>Driven by</th><th>Controls</th><th>Why this step works</th></tr></thead><tbody>
      {p.hops.map((h, k) => <tr key={h.transition}><td>{k + 1}</td>
        <td><b>{h.from_name}</b> → <b>{h.to_name}</b><div className="faint">{rel(h.rel_type)}{h.vulnerabilities.length ? ` · ${h.vulnerabilities.map((v) => v.id).join(", ")}` : ""}</div></td>
        <td className="num">{pct(h.hop_probability, 0)}</td><td><AttrBar h={h} /><div className="faint" style={{ marginTop: 3 }}>{h.dominant_factor}</div></td>
        <td>{h.unprotected ? <span className="tag bad">none</span> : <>{h.factors.controls.map((c) => <span key={c} className="tag ok">{c}</span>)}<div className="faint">−{pct(h.factors.control_reduction, 0)}</div></>}</td>
        <td className="faint" style={{ maxWidth: 480 }}>{h.explanation}</td></tr>)}</tbody></table>
  </div>;
}

function Evidence({ e }: { e: { trials: number; trials_fewer_compromised: number; trials_more_compromised: number } }) {
  return <span className="faint">prevented ≥1 compromise in <b>{e.trials_fewer_compromised}</b>/{e.trials} identical trials · made things worse in <b>{e.trials_more_compromised}</b></span>;
}

function Cuts({ x, plan, hasPlan, onShowCuts, onPick }: { x: ExplainResult; plan: Plan; hasPlan: boolean; onShowCuts: (ids: string[]) => void; onPick: (id: string) => void }) {
  const rec = new Set(x.recommended_cuts.map((c) => c.edge_id));
  const other = x.link_analysis.links.filter((l) => l.in_plan && !rec.has(l.edge_id));
  const uncovered = x.review.not_in_plan;
  return <div className="col" style={{ gap: 10 }}>
    <div className="row" style={{ justifyContent: "space-between" }}>
      <b>Priority order{hasPlan ? " within the containment plan" : ""} (each step adds the cut that removes the most remaining damage)</b>
      <button className="btn small" onClick={() => onShowCuts(x.recommended_cuts.map((c) => c.edge_id))}>Show these cuts on graph</button></div>
    {!x.recommended_cuts.length && <Empty>No single link lowers expected impact noticeably on its own; this attack has redundant routes. Rely on the full plan or on preventive controls (Mitigation page).</Empty>}
    {x.recommended_cuts.map((c) => {
      const p = plan.get(c.edge_id);
      return <div key={c.edge_id} className="card inset" style={{ borderLeft: `4px solid ${INK.ok}` }}>
        <div className="row" style={{ justifyContent: "space-between" }}>
          <b className="click" onClick={() => onPick(c.edge_id)}>Priority {c.order}: {c.attack_from_name} → {c.attack_to_name}</b>
          <span><span className="tag acc">{rel(c.rel_type)}</span><span className="tag ok">−{pct(c.marginal_impact_reduction_fraction, 0)} damage</span><span className="tag">{pct(c.impact_share, 0)} of damage flowed through it</span></span></div>
        <div style={{ marginTop: 6 }}>{c.explanation}</div>
        <div className="grid g3" style={{ marginTop: 8 }}>
          <div><div className="faint">Protects (cut alone)</div>{c.protects.length ? c.protects.map((q) => <div key={q.node}>{q.name} <span className="faint">{pct(q.before, 0)} → {pct(q.after, 0)}</span></div>) : <span className="faint">–</span>}</div>
          <div><div className="faint">Evidence</div><Evidence e={c.paired_evidence} /></div>
          <div><div className="faint">Trade-off for the operator</div>
            {p ? <div>Cut by: {p.names.map((n) => <span key={n} className="tag">{n}</span>)}<div className="faint">action operational impact {num(p.ops)} · cost {p.cost} (hypothetical units)</div></div> : <div className="faint">not part of a containment action</div>}
            <div className="faint">Not an essential-service link; every hard continuity rule holds.</div></div>
        </div>
      </div>;
    })}
    {other.length > 0 && <details><summary><b>Other plan links that were tested ({other.length})</b> <span className="faint">: lower priority, or redundant once the links above are cut</span></summary>
      <LinkTable links={other} onPick={onPick} /></details>}
    {x.review.not_evaluated.length > 0 && <details><summary><b>Plan links ranked by usage only ({x.review.not_evaluated.length})</b> <span className="faint">: used less, not re-simulated one by one</span></summary>
      <div className="scroll" style={{ maxHeight: 260 }}><table><thead><tr><th>Link (attack direction)</th><th>Type</th><th className="num">Share of damage</th><th className="num">On critical paths</th><th className="num">Used in trials</th></tr></thead><tbody>
        {x.review.not_evaluated.map((l) => <tr key={l.edge_id} className="click" onClick={() => onPick(l.edge_id)}><td>{l.attack_from_name} → {l.attack_to_name}</td><td>{rel(l.rel_type)}</td>
          <td className="num">{pct(l.impact_share, 1)}</td><td className="num">{pct(l.critical_path_share, 0)}</td><td className="num">{pct(l.traversal_share, 0)}</td></tr>)}</tbody></table></div></details>}
    {x.review.unused_by_attacker.length > 0 && <details><summary><b>Plan links the attacker never used in this run ({x.review.unused_by_attacker.length})</b> <span className="faint">: precautionary; cutting them does not change this attack</span></summary>
      <ul style={{ paddingLeft: 18 }}>{x.review.unused_by_attacker.map((l) => <li key={l.edge_id}>{l.from_name} → {l.to_name} <span className="faint">({rel(l.rel_type)})</span></li>)}</ul></details>}
    {uncovered.length > 0 && <div className="card inset" style={{ borderLeft: `4px solid ${INK.warn}` }}>
      <b>Attack routes the plan does NOT cut ({uncovered.length})</b>
      <div className="faint" style={{ marginBottom: 6 }}>The attacker relies on these links, but they are outside the containment plan. Each one says whether it could be cut or must be hardened instead.</div>
      <LinkTable links={uncovered} onPick={onPick} /></div>}
    {x.not_cut.length > 0 && <div className="card inset" style={{ borderLeft: `4px solid ${INK.danger}` }}>
      <b>Effective, but must NOT be cut ({x.not_cut.length})</b>
      <ul style={{ paddingLeft: 18, margin: "6px 0 0" }}>{x.not_cut.map((n) => <li key={n.edge_id} style={{ marginBottom: 4 }}><b>{n.from_name} → {n.to_name}</b><div className="faint">{n.reason}</div></li>)}</ul>
      <div className="faint">Harden these instead (MFA, least privilege, monitoring, patching).</div></div>}
    {x.after_cuts.residual_top_paths.length > 0 && <div><b>Risk that remains after the priority cuts</b>
      <ul style={{ paddingLeft: 18, margin: "4px 0" }}>{x.after_cuts.residual_top_paths.map((p, i) => <li key={i}>{pct(p.probability, 1)} of trials: {p.node_names.join(" → ")}</li>)}</ul></div>}
  </div>;
}

function LinkTable({ links, onPick }: { links: XLink[]; onPick: (id: string) => void }) {
  return <div className="scroll" style={{ maxHeight: 300 }}><table><thead><tr><th>Link (attack direction)</th><th>Type</th><th className="num">Share of damage</th><th className="num">Damage if cut alone</th><th>Verdict</th><th>Reason</th></tr></thead><tbody>
    {links.map((l) => <tr key={l.edge_id} className="click" onClick={() => onPick(l.edge_id)}><td><b>{l.attack_from_name}</b> → <b>{l.attack_to_name}</b>{l.essential && <span className="tag warn">essential</span>}</td>
      <td>{rel(l.rel_type)}</td><td className="num">{pct(l.impact_share, 0)}</td><td className="num">−{pct(l.solo_cut.impact_reduction_fraction, 1)}</td>
      <td><span className={`tag ${STATUS[l.status][0]}`}>{STATUS[l.status][1]}</span></td><td className="faint" style={{ maxWidth: 460 }}>{l.reason}</td></tr>)}</tbody></table></div>;
}

function Decide({ x, res, req, plan, onShowCuts }: { x: ExplainResult; res: SimResult; req: SimRequest; plan: Plan; onShowCuts: (ids: string[]) => void }) {
  const options = useMemo(() => {
    const rec = x.recommended_cuts.map((c) => ({ id: c.edge_id, label: `${c.attack_from_name} → ${c.attack_to_name}`, rel: c.rel_type, hint: `priority ${c.order} · −${pct(c.marginal_impact_reduction_fraction, 0)} damage`, kind: "recommended" }));
    const seen = new Set(rec.map((r) => r.id));
    const more = x.link_analysis.links.filter((l) => !seen.has(l.edge_id) && l.status !== "no_effect")
      .map((l) => ({ id: l.edge_id, label: `${l.attack_from_name} → ${l.attack_to_name}`, rel: l.rel_type,
        hint: `${l.in_plan ? "in plan" : "not in plan"} · −${pct(l.solo_cut.impact_reduction_fraction, 1)} damage alone${l.status.startsWith("rejected") ? " · BREAKS an essential service" : ""}`,
        kind: l.status.startsWith("rejected") ? "blocked" : l.in_plan ? "plan" : "extra" }));
    return [...rec, ...more];
  }, [x]);
  const [sel, setSel] = useState<string[]>(() => x.recommended_cuts.map((c) => c.edge_id));
  const [note, setNote] = useState("");
  const toggle = (id: string) => setSel(sel.includes(id) ? sel.filter((s) => s !== id) : [...sel, id]);
  const test = useAction(async (ids: string[]) => {
    const [adm, sim] = await Promise.all([
      api.admissibility(ids),
      api.runSimulation({ ...req, trials: Math.max(100, req.trials), reactive: null, blocked_relationships: ids, enforce_continuity: false, record_trials: 0 }),
    ]);
    return { ids, adm, sim };
  });
  const out = test.result;
  const stale = out && (out.ids.length !== sel.length || out.ids.some((i) => !sel.includes(i)));

  const exportRecord = () => {
    const name = (id: string) => options.find((o) => o.id === id)?.label ?? id;
    const why = (id: string) => x.recommended_cuts.find((c) => c.edge_id === id)?.explanation ?? x.link_analysis.links.find((l) => l.edge_id === id)?.reason ?? "";
    const rec = {
      record: "ImpactGraph operator decision", created_at: new Date().toISOString(), model_notice: x.model_notice,
      scenario: x.scenario, simulation_id: res.simulation_id, configuration: { ...req, explanation_trials: x.config.trials },
      system_recommendation: x.recommended_cuts.map((c) => ({ priority: c.order, edge_id: c.edge_id, link: `${c.attack_from_name} -> ${c.attack_to_name}`, explanation: c.explanation })),
      operator_decision: { cut: sel.map((id) => ({ edge_id: id, link: name(id), in_containment_plan: plan.has(id), rationale_from_system: why(id) })),
        rejected_recommendations: x.recommended_cuts.filter((c) => !sel.includes(c.edge_id)).map((c) => c.edge_id), operator_note: note },
      tested_outcome: out && !stale ? { continuity: out.adm, expected_impact: out.sim.summary.expected_impact_score,
        probability_reach_critical_asset: out.sim.summary.probability_reach_critical_asset, expected_compromised: out.sim.summary.expected_compromised_components } : "not tested",
      baseline_without_cuts: x.baseline,
    };
    const url = URL.createObjectURL(new Blob([JSON.stringify(rec, null, 2)], { type: "application/json" }));
    const a = document.createElement("a"); a.href = url; a.download = `impactgraph-decision-${x.scenario.id}-${Date.now()}.json`; a.click(); URL.revokeObjectURL(url);
  };

  return <div className="col" style={{ gap: 10 }}>
    <div className="faint">Pick the links you want to cut. The system's priority cuts are pre-selected; untick any you reject and add others. Then test your decision in the
      engine (same seed, links blocked for the whole run) and export a record of what you decided and why.</div>
    <div className="scroll" style={{ maxHeight: 320 }}><table><thead><tr><th></th><th>Link (attack direction)</th><th>Type</th><th>Basis</th></tr></thead><tbody>
      {options.map((o) => <tr key={o.id} className="click" onClick={() => toggle(o.id)}>
        <td><input type="checkbox" checked={sel.includes(o.id)} onChange={() => toggle(o.id)} onClick={(e) => e.stopPropagation()} /></td>
        <td><b>{o.label}</b> {o.kind === "recommended" && <span className="tag ok">recommended</span>}{o.kind === "blocked" && <span className="tag bad">essential</span>}{o.kind === "extra" && <span className="tag warn">outside plan</span>}</td>
        <td>{rel(o.rel)}</td><td className="faint">{o.hint}</td></tr>)}</tbody></table></div>
    <label className="f">Operator note (why you decided this)<textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder="e.g. approved priorities 1-3; keep the VPN link open during exams, harden with MFA instead" /></label>
    <div className="row">
      <button className="btn primary" disabled={test.busy || !sel.length} onClick={() => test.run(sel)}>{test.busy ? "Testing…" : `Test my decision (${sel.length} link${sel.length === 1 ? "" : "s"})`}</button>
      <button className="btn" disabled={!sel.length} onClick={() => onShowCuts(sel)}>Show my selection on graph</button>
      <button className="btn" onClick={exportRecord}>Export decision record (JSON)</button>
      {test.busy && <Spinner label="Running the engine with your cuts" />}</div>
    {test.error != null && <ErrorBox error={test.error} />}
    {out && <div className="col" style={{ gap: 8 }}>
      {stale && <div className="tag warn">Selection changed since the last test; test again to update these numbers.</div>}
      <div className={out.adm.admissible ? "banner ok" : "err"} style={{ marginBottom: 0 }}><b>{out.adm.admissible ? "Essential services preserved." : "Your selection breaks essential services."}</b> {out.adm.explanation}</div>
      <table><thead><tr><th>Outcome</th><th className="num">P(critical asset)</th><th className="num">Expected impact</th><th className="num">Expected compromised</th></tr></thead><tbody>
        <tr><td>No cuts (attack before containment)</td><td className="num">{pct(x.baseline.probability_reach_critical, 0)}</td><td className="num">{num(x.baseline.expected_impact, 1)}</td><td className="num">{num(x.baseline.expected_compromised, 1)}</td></tr>
        {res.reactive && <tr><td>Full containment plan (reactive, as simulated above)</td><td className="num">{pct(res.summary.probability_reach_critical_asset, 0)}</td><td className="num">{num(res.summary.expected_impact_score, 1)}</td><td className="num">{num(res.summary.expected_compromised_components, 1)}</td></tr>}
        <tr><td>System priority cuts ({x.recommended_cuts.length})</td><td className="num">{pct(x.after_cuts.probability_reach_critical, 0)}</td><td className="num">{num(x.after_cuts.expected_impact, 1)}</td><td className="num">{num(x.after_cuts.expected_compromised, 1)}</td></tr>
        <tr style={{ fontWeight: 600 }}><td>Your decision ({out.ids.length} cut{out.ids.length === 1 ? "" : "s"})</td><td className="num">{pct(out.sim.summary.probability_reach_critical_asset, 0)}</td><td className="num">{num(out.sim.summary.expected_impact_score, 1)}</td><td className="num">{num(out.sim.summary.expected_compromised_components, 1)}</td></tr>
      </tbody></table>
      <OutcomeNote adm={out.adm} />
    </div>}
  </div>;
}

function OutcomeNote({ adm }: { adm: Admissibility }) {
  if (adm.admissible) return <div className="faint">{adm.paths_preserved}/{adm.paths_total} legitimate service paths and {adm.rules_satisfied}/{adm.rules_total} hard continuity rules hold with your cuts.</div>;
  return <ul style={{ paddingLeft: 18, margin: 0 }}>{adm.violations.map((v, i) => <li key={i}><b>{v.rule}</b>: {v.reason}</li>)}</ul>;
}

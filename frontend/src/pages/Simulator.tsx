import { useEffect, useMemo, useRef, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api/client";
import type { EntryPoint, PathResult, ReactiveCfg, SimRequest, SimResult } from "../api/types";
import CutLinksAlert from "../components/CutLinks";
import DecisionSupport from "../components/DecisionSupport";
import GraphView, { Selection } from "../components/GraphView";
import { EdgeInspector, NodeInspector } from "../components/Inspector";
import { Card, Empty, ErrorBox, Spinner, Stat, Tabs, fmtSec, num, pct, useAction } from "../components/ui";
import { useCore } from "../data";
import { INK, TOOLTIP } from "../theme";

export const DEFAULT_REACTIVE: ReactiveCfg = { detection_delay: 2, response_delay: 1, isolation_delay: 1, containment_effectiveness: null, detection_probability: 1, trigger: { type: "first_compromise" } };
type View = "state" | "heat" | "replay" | "path" | "cuts";

export default function Simulator({ handoff }: { handoff: { scenario_id?: string; entry?: string } | null }) {
  const { graph, scenarios, controls } = useCore();
  const [scenarioId, setScenarioId] = useState(handoff?.scenario_id ?? scenarios[0].id);
  const [trials, setTrials] = useState(2000), [seed, setSeed] = useState(42);
  const [profile, setProfile] = useState<"none" | "baseline" | "preventive">("baseline");
  const [prevSel, setPrevSel] = useState<string[]>([]);
  const [reactiveOn, setReactiveOn] = useState(false), [rc, setRc] = useState<ReactiveCfg>(DEFAULT_REACTIVE);
  const [entries, setEntries] = useState<EntryPoint[]>(handoff?.entry ? [{ node: handoff.entry, initial_probability: 1 }] : []);
  const [addNode, setAddNode] = useState(""), [addP, setAddP] = useState(1);
  const sc = scenarios.find((s) => s.id === scenarioId)!;
  const candidates = useMemo(() => controls.filter((c) => !c.deployed && c.category !== "reactive" && sc.relevant_control_types.includes(c.type)), [controls, sc]);
  useEffect(() => { setPrevSel(candidates.map((c) => c.id)); }, [candidates]);

  const [res, setRes] = useState<SimResult>();
  const [lastReq, setLastReq] = useState<SimRequest>();
  const runA = useAction(async () => {
    const req: SimRequest = { scenario_id: scenarioId, trials, seed, control_set: profile === "none" ? "none" : "baseline", extra_controls: profile === "preventive" ? prevSel : [],
      reactive: reactiveOn ? rc : null, entry_override: entries.length ? entries : null, record_trials: 5 };
    const r = await api.runSimulation(req); setRes(r); setLastReq(req); return r;
  });
  const trialsErr = !Number.isInteger(trials) || trials < 1 || trials > 10000 ? "Trials must be an integer between 1 and 10,000" : seed < 0 || !Number.isInteger(seed) ? "Seed must be a non-negative integer" : null;
  const nodeOpts = useMemo(() => [...graph.nodes].sort((a, b) => a.name.localeCompare(b.name)), [graph]);

  return (
    <>
      <div className="pagehead"><h1>Attack Simulator</h1><p>Runs the backend Monte Carlo engine (<code>POST /api/simulations/run</code>). Nothing on this page is computed in the browser.</p></div>
      <Card title="Configuration">
        <div className="cfg">
          <label className="f">Scenario<select value={scenarioId} onChange={(e) => { setScenarioId(e.target.value); setEntries([]); }}>{scenarios.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>
          <label className="f">Trials (1–10,000)<input type="number" min={1} max={10000} value={trials} onChange={(e) => setTrials(Number(e.target.value))} /></label>
          <label className="f">Random seed<input type="number" min={0} value={seed} onChange={(e) => setSeed(Number(e.target.value))} /></label>
          <label className="f">Security profile<select value={profile} onChange={(e) => setProfile(e.target.value as any)}><option value="none">No controls</option><option value="baseline">Baseline (deployed)</option><option value="preventive">Baseline + preventive candidates</option></select></label>
          <label className="f">Reactive containment<select value={reactiveOn ? "on" : "off"} onChange={(e) => setReactiveOn(e.target.value === "on")}><option value="off">Off</option><option value="on">On (time-based)</option></select></label>
        </div>
        <p className="faint" style={{ margin: "8px 0" }}>{sc.description}</p>
        {profile === "preventive" && <div style={{ marginTop: 6 }}><h3>Candidate preventive controls relevant to this scenario</h3>
          <div className="grid g3" style={{ marginTop: 6 }}>{candidates.map((c) => <label className="chk" key={c.id}><input type="checkbox" checked={prevSel.includes(c.id)} onChange={() => setPrevSel(prevSel.includes(c.id) ? prevSel.filter((x) => x !== c.id) : [...prevSel, c.id])} /><span>{c.name}<small>{c.type} · eff {c.assumed_effectiveness} · cost {c.implementation_cost} · ops {c.operational_impact}</small></span></label>)}</div>
          {!candidates.length && <span className="faint">none relevant</span>}</div>}
        {reactiveOn && <ReactiveForm rc={rc} setRc={setRc} />}
        <div style={{ marginTop: 10 }}><h3>Entry points {entries.length ? "(override)" : "(scenario defaults)"}</h3>
          {entries.length === 0 ? <div className="row" style={{ marginTop: 4 }}>{sc.entry_points.map((e) => <span className="tag" key={e.node}>{e.node} · p₀ {e.initial_probability}</span>)}</div>
            : <div className="row" style={{ marginTop: 4 }}>{entries.map((e) => <span className="tag acc" key={e.node}>{e.node} · p₀ {e.initial_probability} <a href="#" onClick={(ev) => { ev.preventDefault(); setEntries(entries.filter((x) => x.node !== e.node)); }}>✕</a></span>)}<button className="btn small" onClick={() => setEntries([])}>reset to defaults</button></div>}
          <div className="row" style={{ marginTop: 6 }}><select value={addNode} onChange={(e) => setAddNode(e.target.value)} style={{ maxWidth: 320 }}><option value="">Add entry node…</option>{nodeOpts.map((n) => <option key={n.id} value={n.id}>{n.name} ({n.type})</option>)}</select>
            <label className="f" style={{ flexDirection: "row", alignItems: "center" }}>p₀<input type="number" step="0.05" min={0} max={1} value={addP} style={{ width: 70 }} onChange={(e) => setAddP(Number(e.target.value))} /></label>
            <button className="btn small" disabled={!addNode} onClick={() => { setEntries([...entries.filter((x) => x.node !== addNode), { node: addNode, initial_probability: Math.min(1, Math.max(0, addP)) }]); setAddNode(""); }}>add</button>
            <span className="faint">Overriding entries replaces the scenario's. The backend rejects nodes that are not applicable.</span></div></div>
        <div className="row" style={{ marginTop: 12 }}><button className="btn primary" disabled={runA.busy || !!trialsErr} onClick={() => runA.run()}>{runA.busy ? "Running…" : "Run simulation"}</button>
          {runA.busy && <Spinner label="Executing on the backend" />}{trialsErr && <span className="tag bad">{trialsErr}</span>}</div>
        {runA.error != null && <div style={{ marginTop: 8 }}><ErrorBox error={runA.error} /></div>}
      </Card>
      {res && lastReq ? <Results res={res} req={lastReq} /> : !runA.busy && <div style={{ marginTop: 12 }}><Empty>Choose a scenario and click “Run simulation”.</Empty></div>}
    </>
  );
}

export function ReactiveForm({ rc, setRc }: { rc: ReactiveCfg; setRc: (r: ReactiveCfg) => void }) {
  const { graph } = useCore();
  const set = (p: Partial<ReactiveCfg>) => setRc({ ...rc, ...p });
  const t = rc.trigger;
  return (
    <div style={{ marginTop: 8 }}><h3>Reactive containment (discrete steps: 1 hop = 1 step)</h3>
      <div className="cfg" style={{ marginTop: 6 }}>
        <label className="f">Detection delay (steps)<input type="number" min={0} max={50} value={rc.detection_delay} onChange={(e) => set({ detection_delay: Number(e.target.value) })} /></label>
        <label className="f">Response delay<input type="number" min={0} max={50} value={rc.response_delay} onChange={(e) => set({ response_delay: Number(e.target.value) })} /></label>
        <label className="f">Isolation delay<input type="number" min={0} max={50} value={rc.isolation_delay} onChange={(e) => set({ isolation_delay: Number(e.target.value) })} /></label>
        <label className="f">Containment effectiveness<input type="number" step="0.05" min={0} max={1} placeholder="per-action default" value={rc.containment_effectiveness ?? ""} onChange={(e) => set({ containment_effectiveness: e.target.value === "" ? null : Number(e.target.value) })} /></label>
        <label className="f">Detection probability<input type="number" step="0.05" min={0} max={1} value={rc.detection_probability} onChange={(e) => set({ detection_probability: Number(e.target.value) })} /></label>
        <label className="f">Detection trigger<select value={t.type} onChange={(e) => set({ trigger: { type: e.target.value as any, count: 3, critical_threshold: 5, nodes: [], zones: [] } })}>
          <option value="first_compromise">first compromise</option><option value="compromise_count">N components compromised</option><option value="critical_asset">critical asset compromised</option><option value="zone_reached">zone reached</option></select></label>
        {t.type === "compromise_count" && <label className="f">N<input type="number" min={1} value={t.count ?? 3} onChange={(e) => set({ trigger: { ...t, count: Number(e.target.value) } })} /></label>}
        {t.type === "zone_reached" && <label className="f">Zone<select value={t.zones?.[0] ?? ""} onChange={(e) => set({ trigger: { ...t, zones: e.target.value ? [e.target.value] : [] } })}><option value="">choose…</option>{graph.zones.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}</select></label>}
      </div></div>
  );
}

function Results({ res, req }: { res: SimResult; req: SimRequest }) {
  const { graph } = useCore();
  const [view, setView] = useState<View>("state");
  const [tab, setTab] = useState<"nodes" | "paths" | "zones" | "blast" | "reactive" | "availability" | "run">("nodes");
  const [sel, setSel] = useState<Selection>(null);
  const [pathSel, setPathSel] = useState<PathResult | null>(null);
  const [cutsHL, setCutsHL] = useState<string[]>([]);
  const graphRef = useRef<HTMLDivElement>(null);
  const toGraph = () => graphRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  const [trialIdx, setTrialIdx] = useState(0), [step, setStep] = useState(0), [playing, setPlaying] = useState(false);
  const nodes = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph]);
  const edges = useMemo(() => new Map(graph.edges.map((e) => [e.id, e])), [graph]);
  const nres = useMemo(() => new Map(res.nodes.map((n) => [n.id, n])), [res]);
  const s = res.summary, trial = res.visualization.sample_trials[trialIdx];
  const maxStep = trial ? Math.max(0, ...trial.events.map((e) => e.step)) : 0;
  const entryIds = useMemo(() => new Set(res.scenario.entry_points.map((e) => e.node)), [res]);
  useEffect(() => {  // default replay trial = the recorded trial with the largest compromise (most informative)
    const st = res.visualization.sample_trials; let best = 0; st.forEach((t, i) => { if (t.compromised_count > st[best].compromised_count) best = i; });
    setPathSel(null); setCutsHL([]); setStep(0); setTrialIdx(best); setPlaying(false); setSel(null);
  }, [res.simulation_id]);
  useEffect(() => { setStep(0); setPlaying(false); }, [trialIdx]);
  const timer = useRef<number>();
  useEffect(() => {
    if (!playing) return;
    timer.current = window.setInterval(() => setStep((x) => { if (x >= maxStep) { setPlaying(false); return x; } return x + 1; }), 700);
    return () => clearInterval(timer.current);
  }, [playing, maxStep]);

  const { overlay, edgeClass, edgeWidth, dim } = useMemo(() => {
    const overlay: Record<string, { cls?: string[]; p?: number }> = {}, edgeClass: Record<string, string[]> = {}, edgeWidth: Record<string, number> = {};
    let dim = false;
    const critical = (id: string) => (nodes.get(id)?.criticality ?? 0) >= 5;
    void critical;
    if (view === "state" || view === "heat") {
      for (const n of res.nodes) {
        const p = n.compromise_probability;
        overlay[n.id] = view === "heat" ? { cls: ["heat"], p } : { cls: [p >= 0.5 ? "comp" : p > 0 ? "exposed" : "safe"], p };
        if (entryIds.has(n.id)) overlay[n.id].cls!.push("entry");
      }
      const mx = Math.max(1e-9, ...res.visualization.edges.map((e) => e.traversal_frequency));
      for (const e of res.visualization.edges) if (e.traversal_frequency >= 0.08 * mx) { edgeClass[e.edge_id] = ["trav"]; edgeWidth[e.edge_id] = 1 + 5 * Math.sqrt(e.traversal_frequency / mx); }
    } else if (view === "replay" && trial) {
      const upto = trial.events.filter((e) => e.step <= step);
      const hit = new Set(upto.map((e) => e.node));
      for (const n of res.nodes) overlay[n.id] = { cls: [hit.has(n.id) ? "comp" : "safe"] };
      for (const e of upto) { if (e.step === 0 && !e.via) overlay[e.node].cls!.push("entry"); if (e.via) edgeClass[e.via.transition.split(":")[0]] = ["stepedge"]; }
      dim = true;
    } else if (view === "path" && pathSel) {
      const pn = new Set(pathSel.nodes);
      for (const n of res.nodes) overlay[n.id] = { cls: pn.has(n.id) ? ["pathnode"] : ["safe"] };
      for (const st of pathSel.steps) edgeClass[st.edge_id] = ["pathedge"];
      dim = true;
    } else if (view === "cuts") {
      for (const n of res.nodes) {
        const p = n.compromise_probability;
        overlay[n.id] = { cls: [p >= 0.5 ? "comp" : p > 0 ? "exposed" : "safe"], p };
        if (entryIds.has(n.id)) overlay[n.id].cls!.push("entry");
      }
      for (const id of cutsHL) edgeClass[id] = ["cutedge"];
      dim = true;
    }
    return { overlay, edgeClass, edgeWidth, dim };
  }, [view, res, trial, step, pathSel, cutsHL, entryIds, nodes]);

  const pick = (id: string, kind: "node" | "edge") => setSel({ kind, id });
  const selNode = sel?.kind === "node" ? nodes.get(sel.id) : undefined, selEdge = sel?.kind === "edge" ? edges.get(sel.id) : undefined;
  const replayEvents = trial?.events.filter((e) => e.step === step) ?? [];
  const markers = res.reactive?.sample_timeline && trial && res.reactive.sample_timeline.trial === trial.trial ? res.reactive.sample_timeline.events.filter((e) => e.event !== "compromise") : [];

  return (
    <div style={{ marginTop: 12 }} className="col">
      <div className="grid g6">
        <Stat label="Expected compromised" value={num(s.expected_compromised_components)} sub={`components per trial · of ${graph.nodes.length}`} />
        <Stat label="P(critical asset reached)" value={pct(s.probability_reach_critical_asset)} sub={`E[critical] ${num(s.expected_critical_assets_compromised)}`} />
        <Stat label="Expected impact" value={num(s.expected_impact_score, 1)} sub={`${pct(s.expected_impact_fraction)} of max ${s.max_possible_impact_score}`} />
        <Stat label="Blast radius" value={num(res.blast_radius.components_per_trial.mean, 1)} sub={`median ${res.blast_radius.components_per_trial.median} · p95 ${res.blast_radius.components_per_trial.p95} · max ${res.blast_radius.components_per_trial.max}`} />
        <Stat label="Devices affected (upper bound)" value={Math.round(s.expected_devices_affected).toLocaleString()} sub={`P(any entry) ${pct(s.probability_any_entry_compromised)}`} />
        <Stat label="Execution time" value={fmtSec(res.timing.total_seconds)} sub={`${res.timing.ms_per_trial.toFixed(3)} ms/trial · ${res.timing.transitions} transitions`} />
      </div>
      <GivenStarted s={s} />
      <CutLinksAlert res={res} onPick={(id) => pick(id, "edge")} />
      <DecisionSupport res={res} req={req} onPick={(id) => { pick(id, "edge"); toGraph(); }}
        onShowPath={(p) => { setPathSel(p); setView("path"); toGraph(); }} onShowCuts={(ids) => { setCutsHL(ids); setView("cuts"); toGraph(); }} />
      <div className="split" ref={graphRef}>
        <div className="col">
          <div className="row"><Tabs tabs={[["state", "Risk state"], ["heat", "Probability heat"], ["replay", "Trial replay"], ["path", "Attack path"], ["cuts", "Cuts (decision)"]]} value={view} onChange={setView} /></div>
          {view === "replay" && (trial ? <Card><div className="row"><label className="f" style={{ flexDirection: "row", alignItems: "center", gap: 6 }}>Sample trial<select value={trialIdx} onChange={(e) => setTrialIdx(Number(e.target.value))}>{res.visualization.sample_trials.map((t, i) => <option key={t.trial} value={i}>#{t.trial} ({t.compromised_count} compromised)</option>)}</select></label>
            <button className="btn small" onClick={() => setStep(Math.max(0, step - 1))}>◀</button><button className="btn small" onClick={() => { if (!playing && step >= maxStep) setStep(0); setPlaying(!playing); }}>{playing ? "pause" : "play"}</button><button className="btn small" onClick={() => setStep(Math.min(maxStep, step + 1))}>▶</button>
            <input type="range" min={0} max={maxStep} value={step} onChange={(e) => setStep(Number(e.target.value))} style={{ width: 200 }} /><b>step {step}/{maxStep}</b></div>
            <div className="faint" style={{ marginTop: 4 }}>Real event log from trial #{trial.trial}. Step {step}: {replayEvents.length ? replayEvents.map((e) => nodes.get(e.node)?.name ?? e.node).join(", ") : "no new compromises"}</div>
            {markers.length > 0 && <div style={{ marginTop: 4 }}>{markers.map((m, i) => <span key={i} className={`tag ${m.step <= step ? "acc" : ""}`}>step {m.step}: {m.event}</span>)}</div>}</Card>
            : <Empty>No sample trial (no entry point was compromised in the recorded trials).</Empty>)}
          {view === "cuts" && <Card>{cutsHL.length ? <span><b>{cutsHL.length} link{cutsHL.length === 1 ? "" : "s"} shown as cut</b> <span className="faint">(dashed green). Use the decision-support panel above to change the selection.</span></span>
            : <span className="faint">Use “Show these cuts on graph” or “Show my selection on graph” in the decision-support panel.</span>}</Card>}
          {view === "path" && <Card>{pathSel ? <div><b>{pathSel.nodes.map((n) => nodes.get(n)?.name ?? n).join(" → ")}</b><div className="faint">frequency {pathSel.frequency}/{res.summary.trials} ({pct(pathSel.probability, 2)}) · {pathSel.hops} hops · edge types: {pathSel.steps.map((x) => x.rel_type).join(", ")}</div></div> : <span className="faint">Pick an attack path from the “Attack paths” tab below.</span>}</Card>}
          <GraphView data={graph} overlay={overlay} edgeClass={edgeClass} edgeWidth={edgeWidth} dimOthers={dim} selected={sel} onSelect={setSel} height={620} />
          <Legend view={view} />
        </div>
        <Card title="Inspector">
          {selNode ? <div className="col">
            {nres.get(selNode.id) && <div className="card inset"><h3>Simulation result</h3><dl className="kv"><dt>P(compromise)</dt><dd><b>{pct(nres.get(selNode.id)!.compromise_probability, 2)}</b> <span className="faint">95% CI {pct(nres.get(selNode.id)!.ci95_low, 2)} – {pct(nres.get(selNode.id)!.ci95_high, 2)}</span></dd>
              <dt>impact weight</dt><dd>{nres.get(selNode.id)!.impact_weight}</dd><dt>risk contribution</dt><dd>{num(nres.get(selNode.id)!.risk_contribution, 3)}</dd><dt>mean hop depth</dt><dd>{num(nres.get(selNode.id)!.mean_hop_depth)}</dd></dl></div>}
            <NodeInspector node={selNode} nodes={nodes} edges={graph.edges} zoneName={graph.zones.find((z) => z.id === selNode.zone)?.name ?? selNode.zone} onSelect={pick} /></div>
            : selEdge ? <EdgeInspector edge={selEdge} nodes={nodes} onSelect={pick} /> : <Empty>Click a node/edge. Node probabilities come from this run.</Empty>}
        </Card>
      </div>
      <Tabs tabs={[["nodes", "Per-node probability"], ["paths", "Attack paths"], ["zones", "Zone risk"], ["blast", "Blast radius"], ["reactive", "Reactive containment"], ["availability", "Availability"], ["run", "Run details"]]} value={tab} onChange={setTab} />
      {tab === "nodes" && <NodeTable res={res} onPick={(id) => pick(id, "node")} />}
      {tab === "paths" && <PathTable res={res} sel={pathSel} onSel={(p) => { setPathSel(p); setView("path"); }} />}
      {tab === "zones" && <Card title="Zone-level risk"><ResponsiveContainer width="100%" height={Math.max(240, res.zones.length * 26)}><BarChart data={res.zones.filter((z) => z.nodes > 0).map((z) => ({ name: z.name, e: +z.expected_compromised.toFixed(3), p: +(z.probability_any_compromised * 100).toFixed(1) }))} layout="vertical" margin={{ left: 70 }}>
        <CartesianGrid stroke={INK.grid} horizontal={false} /><XAxis type="number" stroke={INK.axis} /><YAxis type="category" dataKey="name" stroke={INK.muted} width={140} fontSize={11} /><Tooltip {...TOOLTIP} /><Bar dataKey="e" name="expected compromised" fill={INK.danger} /><Bar dataKey="p" name="P(any) %" fill={INK.blue} /></BarChart></ResponsiveContainer></Card>}
      {tab === "blast" && <Card title="Blast radius distribution (components compromised per trial)"><ResponsiveContainer width="100%" height={260}><BarChart data={Object.entries(res.blast_radius.histogram_components).map(([k, v]) => ({ k: Number(k), v })).sort((a, b) => a.k - b.k)}><CartesianGrid stroke={INK.grid} /><XAxis dataKey="k" stroke={INK.axis} /><YAxis stroke={INK.axis} /><Tooltip {...TOOLTIP} /><Bar dataKey="v" name="trials" fill={INK.critical} /></BarChart></ResponsiveContainer>
        <div className="faint">mean {num(res.blast_radius.components_per_trial.mean)} · median {res.blast_radius.components_per_trial.median} · p95 {res.blast_radius.components_per_trial.p95} · max {res.blast_radius.components_per_trial.max} · zones reached/trial {num(res.blast_radius.zones_reached_per_trial.mean)} · max depth {num(res.blast_radius.max_hop_depth.mean)}</div></Card>}
      {tab === "reactive" && <ReactivePanel res={res} />}
      {tab === "availability" && <AvailabilityPanel res={res} />}
      {tab === "run" && <Card title="Run details"><dl className="kv"><dt>simulation id</dt><dd className="mono">{res.simulation_id}</dd><dt>trials / seed</dt><dd>{res.summary.trials} / {res.summary.seed}</dd><dt>controls</dt><dd>{res.controls.control_set}: {res.controls.applied.map((c) => <span className="tag" key={c.id}>{c.name}</span>)}</dd>
        <dt>timing</dt><dd>setup {fmtSec(res.timing.setup_seconds)} · trials {fmtSec(res.timing.trials_seconds)} · total {fmtSec(res.timing.total_seconds)}</dd><dt>model notice</dt><dd>{res.model_notice}</dd></dl></Card>}
    </div>
  );
}

function Legend({ view }: { view: View }) {
  const li = (c: string, t: string) => <span className="li" key={t}><span className="sq" style={{ background: c }} />{t}</span>;
  return <div className="row" style={{ gap: 4 }}>
    {view === "state" && <>{li(INK.danger, "compromised (P ≥ 50%)")}{li(INK.exposed, "exposed (0 < P < 50%)")}{li(INK.safe, "safe (never compromised)")}<span className="li"><span className="sq" style={{ border: `2px solid ${INK.critical}` }} />critical asset</span><span className="li"><span className="sw" style={{ borderColor: INK.danger, width: 20 }} />traversed edge (≥ 8% of the most-used edge; width ∝ frequency)</span></>}
    {view === "heat" && <><span className="li">P(compromise)</span><span className="sq" style={{ width: 120, background: `linear-gradient(90deg, rgb(${INK.heatLow.join(",")}), rgb(${INK.heatHigh.join(",")}))` }} /><span className="li">0 → 100%</span></>}
    {view === "replay" && <>{li(INK.danger, "compromised by this step")}{li(INK.safe, "not (yet) compromised")}<span className="li"><span className="sw" style={{ borderColor: INK.danger, width: 20 }} />edge used</span></>}
    {view === "path" && <>{li(INK.path, "attack path")}{li(INK.safe, "other")}</>}
    {view === "cuts" && <>{li(INK.danger, "compromised (P ≥ 50%)")}{li(INK.exposed, "exposed")}{li(INK.safe, "safe")}<span className="li"><span className="sw" style={{ borderColor: INK.ok, borderTopStyle: "dashed", width: 20 }} />link to cut</span></>}</div>;
}

function NodeTable({ res, onPick }: { res: SimResult; onPick: (id: string) => void }) {
  const [q, setQ] = useState(""), [all, setAll] = useState(false);
  const rows = res.nodes.filter((n) => (all || n.compromise_probability > 0) && (n.name + n.id).toLowerCase().includes(q.toLowerCase())).sort((a, b) => b.compromise_probability - a.compromise_probability);
  return <Card title={`Per-node compromise probability (${rows.length})`} right={<div className="row"><input placeholder="filter…" value={q} onChange={(e) => setQ(e.target.value)} /><label className="faint"><input type="checkbox" checked={all} onChange={() => setAll(!all)} /> include P=0</label></div>}>
    <div className="scroll" style={{ maxHeight: 420 }}><table><thead><tr><th>Component</th><th>Type</th><th>Crit.</th><th className="num">P(compromise)</th><th className="num">95% CI (Wilson)</th><th className="num">Impact w</th><th className="num">Risk</th><th className="num">Mean depth</th></tr></thead><tbody>
      {rows.map((n) => <tr key={n.id} className="click" onClick={() => onPick(n.id)}><td>{n.name}{n.is_entry && <span className="tag acc">entry</span>}</td><td className="faint">{n.type}</td><td>{n.criticality}</td><td className="num"><div>{pct(n.compromise_probability, 2)}</div><div className="bar"><i style={{ width: `${n.compromise_probability * 100}%` }} /></div></td>
        <td className="num">{pct(n.ci95_low, 2)} – {pct(n.ci95_high, 2)}</td><td className="num">{n.impact_weight}</td><td className="num">{num(n.risk_contribution, 3)}</td><td className="num">{num(n.mean_hop_depth)}</td></tr>)}</tbody></table></div></Card>;
}

function PathTable({ res, sel, onSel }: { res: SimResult; sel: PathResult | null; onSel: (p: PathResult) => void }) {
  const { graph } = useCore();
  const [which, setWhich] = useState<"top" | "best">("top");
  const name = (id: string) => graph.nodes.find((n) => n.id === id)?.name ?? id;
  const list = which === "top" ? res.top_paths : res.best_path_per_target;
  return <Card title="Attack paths (observed in simulation trials)" right={<select value={which} onChange={(e) => setWhich(e.target.value as any)}><option value="top">most frequent paths to target assets</option><option value="best">best path per target asset</option></select>}>
    {!list.length ? <Empty>No path reached a target asset in this run.</Empty> : <div className="scroll" style={{ maxHeight: 420 }}><table><thead><tr><th>#</th><th>Target</th><th className="num">Frequency</th><th className="num">P(path)</th><th className="num">Share of target</th><th className="num">Hops</th><th>Path (click to highlight)</th></tr></thead><tbody>
      {list.map((p, i) => <tr key={i} className={`click ${sel === p ? "sel" : ""}`} onClick={() => onSel(p)}><td>{p.rank}</td><td>{name(p.target)}</td><td className="num">{p.frequency}</td><td className="num">{pct(p.probability, 2)}</td><td className="num">{pct(p.share_of_target_compromises)}</td><td className="num">{p.hops}</td>
        <td>{p.nodes.map(name).join(" → ")}<div className="faint">{p.steps.map((s) => s.rel_type + (s.direction === "reverse" ? " (reverse)" : "")).join(" · ")}</div></td></tr>)}</tbody></table></div>}</Card>;
}

function ReactivePanel({ res }: { res: SimResult }) {
  const r = res.reactive;
  if (!r) return <Empty>Reactive containment was not enabled for this run. Turn it on in the configuration and re-run.</Empty>;
  const st = r.statistics, cf = r.counterfactual_without_containment;
  const m = (x: { mean: number } | null) => (x ? num(x.mean) : "–");
  return <div className="col">
    <div className="grid g4"><Stat label="P(detected)" value={pct(st.probability_detected)} sub={`trigger occurred ${pct(st.probability_trigger_occurred)}`} /><Stat label="Detection step (mean)" value={m(st.detection_step)} sub={`response ${m(st.response_step)}`} />
      <Stat label="Containment effective step" value={m(st.containment_effective_step)} sub={`before containment: ${m(st.components_compromised_before_containment)} components`} /><Stat label="Prevented per trial" value={num(cf.mean_components_prevented_per_trial)} sub={`vs ${num(cf.expected_compromised_components)} without containment`} /></div>
    <Card title="Timeline (steps)">{r.reference_timeline.map((t) => <div key={t.step + t.event} className="row"><span className="tag acc">step {t.step}</span>{t.event}</div>)}
      <div className="faint" style={{ marginTop: 6 }}>Paired with the same seed: {cf.trials_with_fewer_compromises} trials had fewer compromises, {cf.trials_equal} equal, {cf.trials_with_more_compromises} more. Already-compromised components remain compromised: {cf.already_compromised_remain_compromised ? "yes" : "NO"}.</div></Card>
    <Card title="Containment actions">
      <table><thead><tr><th>Action</th><th className="num">Eff.</th><th className="num">Relationships blocked</th><th className="num">Kept for continuity</th><th className="num">Cost</th><th className="num">Ops impact</th></tr></thead><tbody>
        {r.actions.map((a) => <tr key={a.id}><td>{a.name}<div className="faint mono">{a.id}</div></td><td className="num">{a.effectiveness}</td><td className="num">{a.blocked_relationships.length}</td><td className="num">{a.kept_for_continuity_count}</td><td className="num">{a.implementation_cost}</td><td className="num">{a.operational_impact}</td></tr>)}</tbody></table>
      <div className="faint" style={{ marginTop: 6 }}>{r.assumptions.join(" · ")}</div></Card></div>;
}

function AvailabilityPanel({ res }: { res: SimResult }) {
  const a = res.availability, c = a.continuity;
  return <div className="col">
    <div className="grid g4"><Stat label="Services potentially affected" value={num(a.expected_services_potentially_affected)} sub={`of ${a.services_considered} applications`} /><Stat label="Essential services affected" value={num(a.expected_essential_services_potentially_affected)} sub={`${pct(a.expected_essential_services_available_fraction)} available`} />
      <Stat label="P(any essential service affected)" value={pct(a.probability_any_essential_service_affected)} /><Stat label="Continuity" value={c.admissible ? "compliant" : "VIOLATED"} sub={`${c.hard_rules_satisfied}/${c.hard_rules_total} hard rules · ${c.legitimate_paths_preserved}/${c.legitimate_paths_total} paths · ${c.cut_relationships} relationships cut`} /></div>
    {!c.admissible && <div className="err">{c.explanation}</div>}
    <Card title="Per-service exposure"><div className="faint">{a.definition}</div><table><thead><tr><th>Service</th><th>Crit.</th><th className="num">P(self compromised)</th><th className="num">P(dependency compromised)</th><th className="num">P(potentially affected)</th></tr></thead><tbody>
      {a.per_service.map((s) => <tr key={s.id}><td>{s.name}</td><td>{s.criticality}</td><td className="num">{pct(s.p_self_compromised)}</td><td className="num">{pct(s.p_dependency_compromised)}</td><td className="num">{pct(s.p_potentially_affected)}</td></tr>)}</tbody></table></Card></div>;
}

/** Same metrics, averaged only over the trials in which the attack actually started (an entry point was compromised). */
function GivenStarted({ s }: { s: SimResult["summary"] }) {
  const g = s.given_attack_started;
  if (!g || !g.trials || g.expected_compromised_components == null) return null;
  const f = (v: number | null, d = 2) => (v == null ? "–" : v.toFixed(d));
  return (
    <div className="card inset" style={{ padding: "10px 14px" }}>
      <div className="row" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
        <b>If the attack starts</b>
        <span className="faint" style={{ fontSize: 12 }}>
          the attack started in {pct(g.fraction_of_trials)} of trials ({g.trials.toLocaleString()} of {s.trials.toLocaleString()}); the figures above average over all trials, including those with no compromise
        </span>
      </div>
      <div className="grid g4" style={{ marginTop: 8 }}>
        <Stat label="Compromised components" value={f(g.expected_compromised_components)} sub={`vs ${num(s.expected_compromised_components)} averaged over all trials`} />
        <Stat label="Beyond the entry points" value={f(g.expected_compromised_excluding_entries)} sub="components the attack spread to" />
        <Stat label="P(critical asset reached)" value={g.probability_reach_critical_asset == null ? "–" : pct(g.probability_reach_critical_asset)} sub={`vs ${pct(s.probability_reach_critical_asset)} over all trials`} />
        <Stat label="Expected impact" value={f(g.expected_impact_score, 1)} sub={`vs ${num(s.expected_impact_score, 1)} over all trials`} />
      </div>
    </div>
  );
}

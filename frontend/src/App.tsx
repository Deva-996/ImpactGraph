import { Suspense, lazy, useEffect, useState } from "react";
import { api } from "./api/client";
import { CoreProvider, useCore } from "./data";
import { Spinner } from "./components/ui";
// pages are code-split: each loads on first visit (keeps the initial bundle small)
const Overview = lazy(() => import("./pages/Overview"));
const Explorer = lazy(() => import("./pages/Explorer"));
const Simulator = lazy(() => import("./pages/Simulator"));
const SupplyChain = lazy(() => import("./pages/SupplyChain"));
const Mitigation = lazy(() => import("./pages/Mitigation"));
const Explain = lazy(() => import("./pages/Explain"));
const MlDetection = lazy(() => import("./pages/MlDetection"));
import { Landing, Mark, NotFound } from "./pages/Landing";
import NetworkBackdrop from "./components/NetworkBackdrop";

const PAGES = [
  ["overview", "Overview"], ["explorer", "Network Explorer"], ["simulator", "Attack Simulator"], ["supply", "Supply Chain"], ["mitigation", "Mitigation & Risk"], ["explain", "Explain Attack"], ["ml", "ML Detection"],
] as const;
type PageId = (typeof PAGES)[number][0];

/** Small stroke icons (inline SVG, no icon dependency). */
const ICONS: Record<PageId, JSX.Element> = {
  overview: <><rect x="3" y="3" width="7" height="8" rx="1.5" /><rect x="14" y="3" width="7" height="5" rx="1.5" /><rect x="14" y="12" width="7" height="9" rx="1.5" /><rect x="3" y="15" width="7" height="6" rx="1.5" /></>,
  explorer: <><circle cx="6" cy="6" r="2.5" /><circle cx="18" cy="8" r="2.5" /><circle cx="9" cy="18" r="2.5" /><path d="M8.3 7l7.4 .8M7 8.3l1.3 7.2M16.6 10l-5.8 6.3" /></>,
  simulator: <><circle cx="12" cy="12" r="2" /><circle cx="12" cy="12" r="6" /><path d="M12 2v4M12 18v4M2 12h4M18 12h4" /></>,
  supply: <><path d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z" /><path d="M4 7.5l8 4.5 8-4.5M12 12v9" /></>,
  mitigation: <><path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3z" /><path d="M9 12l2 2 4-4" /></>,
  explain: <><circle cx="12" cy="12" r="9" /><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6v.6M12 17.5v.01" /></>,
  ml: <><path d="M4 18V9M10 18V5M16 18v-7M22 18H2" /><circle cx="19" cy="6" r="2" /></>,
};

function Shell() {
  const { dataset, graph, reload } = useCore();
  const [epoch, setEpoch] = useState(0), [resetMsg, setResetMsg] = useState<string>();
  const imported = graph.nodes.filter((n) => !n.synthetic).length;
  const [page, setPage] = useState<PageId>((location.hash.slice(1) as PageId) || "overview");
  const [health, setHealth] = useState<string>("…");
  // cross-page handoff (e.g. Supply Chain -> Simulator with an entry override)
  const [handoff, setHandoff] = useState<{ scenario_id?: string; entry?: string } | null>(null);
  useEffect(() => { location.hash = page; }, [page]);
  useEffect(() => { api.health().then((h) => setHealth(`API v${h.version}`)).catch(() => setHealth("API down")); }, []);
  /** Explicit demo reset: confirmation dialog first, then removes all SBOM imports and clears the run history. */
  const resetDemo = async () => {
    try {
      const [boms, runs] = await Promise.all([api.sboms(), api.listSimulations()]);
      if (!window.confirm(`Reset the demo to the clean synthetic baseline?

This removes ${boms.length} imported SBOM(s) (${imported} imported graph nodes) and clears ${runs.length} stored simulation run(s). It cannot be undone.`)) return;
      const r = await api.resetImports(); await api.clearSimulations(); await api.mlClearAlerts(); await api.publicClearAlerts();
      setResetMsg(`Reset done: ${r.removed.length} SBOM(s) removed; graph is ${r.graph.nodes} nodes / ${r.graph.edges} edges.`);
      reload(); setEpoch((e) => e + 1); setHandoff(null);
    } catch (e) { setResetMsg(`Reset failed: ${(e as Error).message}`); }
  };
  const go = (p: PageId, h?: { scenario_id?: string; entry?: string }) => { setHandoff(h ?? null); setPage(p); };
  return (
    <div className="app">
      <NetworkBackdrop mode="still" className="app-canvas" />
      <div className="siderail"><aside className="side">
        <a className="brand" href="#home" title="Back to the landing page"><Mark /><b>ImpactGraph</b><small>cyber-risk simulation</small></a>
        {PAGES.map(([id, label]) => <button key={id} className={`nav ${page === id ? "on" : ""}`} title={label} onClick={() => go(id)}><svg className="ic" viewBox="0 0 24 24" aria-hidden="true">{ICONS[id]}</svg>{label}</button>)}
        <div className="sidefoot">
          <div><span className={`dot ${health.startsWith("API v") ? "ok" : "bad"}`} />{health}</div>
          <div>dataset {dataset.summary.dataset_id} {dataset.summary.dataset_version}</div>
          <div>{dataset.summary.node_count} nodes · {dataset.summary.edge_count} edges</div>
          <div>{imported ? <span className="tag warn">+{imported} imported (SBOM)</span> : <span className="tag ok">clean baseline</span>}</div>
          <button className="btn small" style={{ marginTop: 6 }} onClick={resetDemo}>Reset demo state…</button>
          <div className="mono" title={dataset.summary.fingerprint}>fp {dataset.summary.fingerprint.slice(0, 10)}</div>
        </div>
      </aside></div>
      <main className="main" key={epoch}>
        <div className="banner">Synthetic dataset — not RVCE infrastructure. All probabilities are hypothetical model assumptions, not measured likelihoods.</div>
        {resetMsg && <div className="banner ok">{resetMsg} <a href="#" onClick={(e) => { e.preventDefault(); setResetMsg(undefined); }}>dismiss</a></div>}
        <Suspense fallback={<Spinner label="Loading page…" />}>
        {page === "overview" && <Overview go={go} />}
        {page === "explorer" && <Explorer />}
        {page === "simulator" && <Simulator handoff={handoff} />}
        {page === "supply" && <SupplyChain go={go} />}
        {page === "mitigation" && <Mitigation />}
        {page === "explain" && <Explain />}
        {page === "ml" && <MlDetection />}
        </Suspense>
      </main>
    </div>
  );
}
export type Go = (p: PageId, h?: { scenario_id?: string; entry?: string }) => void;
type Route = "landing" | "app" | "notfound";
const routeOf = (h: string): Route => (h === "" || h === "home" ? "landing" : PAGES.some(([id]) => id === h) ? "app" : "notfound");

/** Hash routing: "" / #home = landing, #<page> = dashboard, anything else = 404. The dashboard loads data only once entered. */
export default function App() {
  const [route, setRoute] = useState<Route>(routeOf(location.hash.slice(1)));
  useEffect(() => {
    const on = () => setRoute(routeOf(location.hash.slice(1)));
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  if (route === "landing") return <Landing />;
  if (route === "notfound") return <NotFound />;
  return <CoreProvider><Shell /></CoreProvider>;
}

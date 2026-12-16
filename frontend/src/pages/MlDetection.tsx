import { useState } from "react";
import { api } from "../api/client";
import type { MlAlert, MlClassification, MlDetection, MlRecord, MlTriggerResult } from "../api/types";
import { Card, Empty, ErrorBox, Spinner, Stat, Tabs, num, pct, useAction, useAsync } from "../components/ui";
import { useCore } from "../data";
import MlPublic from "./MlPublic";

const PRESETS: Record<string, { label: string; attacks: { component_id: string; category: string; intensity: number }[] }> = {
  none: { label: "Normal baseline only (no injected attack)", attacks: [] },
  student: { label: "Student BYOD endpoint compromise", attacks: [{ component_id: "stu-ep-byod", category: "suspicious_student_endpoint", intensity: 1 }] },
  faculty: { label: "Faculty credential abuse", attacks: [{ component_id: "fac-ep-laptops", category: "suspicious_faculty_credentials", intensity: 1 }] },
  dependency: { label: "Malicious dependency (log4j-core)", attacks: [{ component_id: "pkg-log4j-core", category: "malicious_dependency", intensity: 1 }] },
  vendor: { label: "Vendor access abuse (managed IT)", attacks: [{ component_id: "ven-managed-it", category: "suspicious_vendor_access", intensity: 1 }] },
  mixed: { label: "Mixed: student + faculty + dependency + vendor", attacks: [
    { component_id: "stu-ep-byod", category: "suspicious_student_endpoint", intensity: 0.9 }, { component_id: "fac-ep-laptops", category: "suspicious_faculty_credentials", intensity: 0.9 },
    { component_id: "pkg-log4j-core", category: "malicious_dependency", intensity: 0.9 }, { component_id: "ven-managed-it", category: "suspicious_vendor_access", intensity: 0.9 }] },
  mismatch: { label: "Student-style attack on a database (no scenario applies)", attacks: [{ component_id: "db-lms", category: "suspicious_student_endpoint", intensity: 1 }] },
};

function SyntheticMl() {
  const { scenarios } = useCore();
  const status = useAsync(() => api.mlStatus());
  const alerts = useAsync(() => api.mlAlerts());
  const [contam, setContam] = useState(0.05), [seed, setSeed] = useState(7), [preset, setPreset] = useState("student"), [minConf, setMinConf] = useState(0.5);
  const [records, setRecords] = useState<MlRecord[]>([]);
  const [det, setDet] = useState<Record<string, MlDetection>>({}), [cls, setCls] = useState<Record<string, MlClassification>>({});
  const [review, setReview] = useState<MlAlert | null>(null), [confirmed, setConfirmed] = useState(false), [trials, setTrials] = useState(2000), [simSeed, setSimSeed] = useState(42);
  const [triggered, setTriggered] = useState<MlTriggerResult>();

  const train = useAction(async () => { await api.mlTrain(contam); status.reload(); });
  const gen = useAction(async () => { const r = await api.mlGenerate({ seed, attacks: PRESETS[preset].attacks }); setRecords(r.records); setDet({}); setCls({}); return r; });
  const detect = useAction(async () => { const r = await api.mlDetect(records); setDet(Object.fromEntries(r.results.map((x) => [x.record_id, x]))); status.reload(); return r; });
  const classify = useAction(async () => { const r = await api.mlClassify(records); setCls(Object.fromEntries(r.results.map((x) => [x.record_id, x]))); return r; });
  const mkAlerts = useAction(async () => { const r = await api.mlAlertsGenerate(records, minConf); alerts.reload(); return r; });
  const trig = useAction(async (a: MlAlert) => { const r = await api.mlTrigger(a.alert_id, { confirm: true, trials, seed: simSeed }); setTriggered(r); setReview(null); setConfirmed(false); alerts.reload(); return r; });

  const m = status.data?.metrics;
  const rows = records.map((r) => ({ r, d: det[r.record_id], c: cls[r.record_id] })).filter((x) => x.d || x.c)
    .sort((a, b) => (b.d?.anomaly_score ?? 0) - (a.d?.anomaly_score ?? 0)).slice(0, 14);
  const scName = (id: string | null) => scenarios.find((s) => s.id === id)?.name ?? id;

  return (
    <>
      <div className="grid g2">
        <Card title="1 · Models" right={<span className="tag warn">trained on SYNTHETIC data</span>}>
          {status.loading ? <Spinner /> : status.error ? <ErrorBox error={status.error} onRetry={status.reload} /> : !status.data?.trained ? (
            <Empty>No trained models on disk yet (they are trained automatically on first use, or now).</Empty>
          ) : (
            <div className="grid g3">
              <Stat label="Isolation Forest F1" value={num(m?.isolation_forest.f1, 3)} sub={`AUC ${num(m?.isolation_forest.roc_auc, 3)} · FPR ${pct(m?.isolation_forest.false_positive_rate)}`} />
              <Stat label="Random Forest macro-F1" value={num(m?.random_forest.macro_f1, 3)} sub={`accuracy ${pct(m?.random_forest.accuracy)}`} />
              <Stat label="Contamination" value={status.data.contamination} sub={`trained ${status.data.trained_at?.slice(0, 10)}`} />
            </div>)}
          <p className="faint" style={{ fontSize: 12 }}>{status.data?.metrics?.data ?? status.data?.provenance.note} UNSW-NB15 / CICIDS2017 were not used.</p>
          <div className="row">
            <label className="f">Contamination (assumed anomaly share)<input type="number" step={0.01} min={0.01} max={0.5} value={contam} onChange={(e) => setContam(+e.target.value)} /></label>
            <button className="btn" disabled={train.busy} onClick={() => train.run()}>{train.busy ? "Training…" : status.data?.trained ? "Retrain models" : "Train / load models"}</button>
          </div>
          {train.error != null && <ErrorBox error={train.error} />}
        </Card>
        <Card title="2 · Telemetry (synthetic)">
          <div className="row">
            <label className="f" style={{ flex: 1 }}>Scenario preset<select value={preset} onChange={(e) => setPreset(e.target.value)}>{Object.entries(PRESETS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</select></label>
            <label className="f" style={{ width: 80 }}>Seed<input type="number" value={seed} onChange={(e) => setSeed(+e.target.value)} /></label>
            <button className={`btn ${records.length ? "" : "primary"}`} disabled={gen.busy} onClick={() => gen.run()}>Generate telemetry</button>
          </div>
          {gen.error != null && <ErrorBox error={gen.error} />}
          <p className="faint" style={{ fontSize: 12 }}>{records.length ? `${records.length} synthetic records (one per campus component, 10 features each: CPU, memory, packets/s, bytes sent/received, connections, failed logins, unusual outbound, DNS rate, flow duration).` : "Generate one telemetry window for all campus components, optionally with an injected attack."}</p>
          <div className="row">
            <button className="btn" disabled={!records.length || detect.busy} onClick={() => detect.run()}>Run anomaly detection</button>
            <button className="btn" disabled={!records.length || classify.busy} onClick={() => classify.run()}>Run attack classification</button>
            <label className="f" style={{ width: 130 }}>Min. confidence<input type="number" step={0.05} min={0} max={1} value={minConf} onChange={(e) => setMinConf(+e.target.value)} /></label>
            <button className={`btn ${records.length && !review ? "primary" : ""}`} disabled={!records.length || mkAlerts.busy} onClick={() => mkAlerts.run()}>Generate alerts</button>
          </div>
          {[detect.error, classify.error, mkAlerts.error].map((e, i) => e != null && <ErrorBox key={i} error={e} />)}
          {mkAlerts.result && <p className="faint" style={{ fontSize: 12 }}>{mkAlerts.result.alerts_created} alert(s) created from {records.length} records.</p>}
        </Card>
      </div>
      <Card title="3 · Detections (top 14 by anomaly score)">
        {!rows.length ? <Empty>Run anomaly detection and/or classification on generated telemetry.</Empty> : (
          <div className="scroll"><table><thead><tr><th>Component</th><th className="num">Anomaly score</th><th>Flag</th><th>Predicted category</th><th className="num">Confidence</th><th>Top deviation (z vs. baseline)</th><th>Synthetic label</th></tr></thead><tbody>
            {rows.map(({ r, d, c }) => <tr key={r.record_id}><td>{r.component_id}</td><td className="num">{d ? num(d.anomaly_score, 3) : "–"}</td>
              <td>{d ? <span className={`tag ${d.anomaly_flag ? "bad" : "ok"}`}>{d.anomaly_flag ? "anomalous" : "normal"}</span> : "–"}</td>
              <td>{c?.predicted_attack_category ?? "–"}</td><td className="num">{c ? pct(c.confidence, 0) : "–"}</td>
              <td className="faint">{d?.top_deviations[0] ? `${d.top_deviations[0].feature} ${d.top_deviations[0].z_score_vs_normal_baseline.toFixed(1)}` : "–"}</td>
              <td className="faint">{r.synthetic_ground_truth}</td></tr>)}</tbody></table></div>)}
      </Card>
      <Card title="4 · Alerts — review and confirm" right={<span className="faint">{alerts.data?.length ?? 0} stored</span>}>
        {alerts.error != null ? <ErrorBox error={alerts.error} onRetry={alerts.reload} /> : !alerts.data?.length ? <Empty>No alerts yet. Generate alerts from telemetry above.</Empty> : (
          <div className="scroll"><table><thead><tr><th>Alert</th><th>Component</th><th className="num">Score</th><th>Category</th><th className="num">Conf.</th><th>Recommended scenario</th><th>Status</th><th /></tr></thead><tbody>
            {alerts.data.slice(0, 12).map((a) => <tr key={a.alert_id}><td className="mono">{a.alert_id}</td><td>{a.component_id}</td><td className="num">{num(a.anomaly_score, 3)}</td><td>{a.predicted_attack_category}</td><td className="num">{pct(a.confidence, 0)}</td>
              <td>{a.recommended_scenario ? scName(a.recommended_scenario) : <span className="faint" title={a.trigger_reason}>none — {a.trigger_reason}</span>}</td>
              <td><span className={`tag ${a.status === "pending_review" ? "warn" : "ok"}`}>{a.status}</span></td>
              <td>{a.trigger_eligible && a.status === "pending_review" && <button className="btn small" onClick={() => { setReview(a); setConfirmed(false); setTriggered(undefined); }}>Review…</button>}</td></tr>)}</tbody></table></div>)}
        {review && (
          <div className="card" style={{ marginTop: 10, borderColor: "var(--accent)" }}>
            <h3>Review alert {review.alert_id}</h3>
            <p>{review.component_name} ({review.component_id}) was flagged anomalous (score {num(review.anomaly_score, 3)}) and classified <b>{review.predicted_attack_category}</b> with {pct(review.confidence, 0)} model confidence.
              This is a suspicion from a synthetic-trained model, <b>not</b> a confirmed compromise. Proposed scenario: <b>{scName(review.recommended_scenario)}</b>, with this component as the entry point and the scenario's own hypothetical entry probability (ML confidence is not used).</p>
            <div className="row">
              <label className="f" style={{ width: 90 }}>Trials<input type="number" min={100} max={10000} value={trials} onChange={(e) => setTrials(+e.target.value)} /></label>
              <label className="f" style={{ width: 80 }}>Seed<input type="number" value={simSeed} onChange={(e) => setSimSeed(+e.target.value)} /></label>
              <label className="chk"><input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />I confirm this scenario should be simulated</label>
              <button className="btn primary" disabled={!confirmed || trig.busy} onClick={() => trig.run(review)}>{trig.busy ? "Running…" : "Launch Monte Carlo simulation"}</button>
              <button className="btn" onClick={() => setReview(null)}>Cancel</button>
            </div>
          </div>)}
        {trig.error != null && <ErrorBox error={trig.error} />}
        {triggered && (
          <div className="card" style={{ marginTop: 10 }}>
            <h3>Simulation launched from alert {triggered.alert.alert_id}</h3>
            <div className="grid g3">
              <Stat label="Expected compromised" value={num(triggered.summary.expected_compromised_components)} sub={`${scName(triggered.scenario_id)} · entry ${triggered.entry_point.node} p0=${triggered.entry_point.initial_probability}`} />
              <Stat label="P(reach critical asset)" value={pct(triggered.summary.probability_reach_critical_asset)} />
              <Stat label="Expected impact" value={num(triggered.summary.expected_impact_score, 1)} sub={`run ${triggered.simulation_id}`} />
            </div>
            <p className="faint" style={{ fontSize: 12 }}>Hypothetical model output from the existing Monte Carlo engine. Open the run in Network Explorer (overlay) or compare mitigations on the Mitigation &amp; Risk page.</p>
          </div>)}
      </Card>
    </>
  );
}

type Mode = "synthetic" | "public";

/** Dataset selection: the synthetic-campus mode (default, unchanged) and the separate public-dataset (UNSW-NB15) mode. */
export default function MlDetectionPage() {
  const [mode, setMode] = useState<Mode>("synthetic");
  return (
    <>
      <div className="pagehead"><h1>ML Detection</h1>
        {mode === "synthetic"
          ? <p>Isolation Forest (anomaly detection) and Random Forest (attack classification) on <b>synthetic</b> per-component telemetry. Alerts are
            <b> proposals</b>: nothing is marked compromised until you confirm a scenario, and ML confidence never feeds propagation probabilities.</p>
          : <p>The same two model types trained on the <b>public UNSW-NB15 benchmark</b> (official train/test partition). Kept separate from the synthetic campus mode: different data, models, metrics and alerts.
            Alerts are <b>proposals</b>; you choose any campus scenario and confirm it, and ML confidence never feeds propagation probabilities.</p>}
      </div>
      <Tabs<Mode> tabs={[["synthetic", "Synthetic campus"], ["public", "Public dataset (UNSW-NB15)"]]} value={mode} onChange={setMode} />
      {mode === "synthetic" ? <SyntheticMl /> : <MlPublic />}
    </>
  );
}

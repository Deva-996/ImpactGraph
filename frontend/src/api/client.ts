import type {
  Admissibility, CompareResult, Control, DatasetInfo, GraphData, ReactiveAction, ReactiveCfg, EntryPoint, Scenario, SbomListItem,
  SbomRecord, SbomSample, SbomUploadResponse, SimListItem, SimRequest, SimResult, MlRecord, MlDetection, MlClassification, MlAlert, MlStatus, MlTriggerResult,
  PublicStatus, PublicReplayResult, PublicAlert, PublicTriggerResult, ExplainRequest, ExplainResult,
} from "./types";

/** Error carrying the backend's HTTP status and a human-readable detail (FastAPI `detail`, string or structured). */
export class ApiError extends Error {
  constructor(public status: number, message: string, public detail?: unknown) { super(message); }
}

function describe(detail: unknown): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) return detail.map((d) => (d && typeof d === "object" && "msg" in d ? `${(d as any).loc?.slice(1).join(".")}: ${(d as any).msg}` : JSON.stringify(d))).join("; ");
  if (detail && typeof detail === "object") {
    const d = detail as any;
    if (d.message) return `${d.message}${Array.isArray(d.errors) ? ": " + d.errors.join("; ") : ""}`;
    return JSON.stringify(detail);
  }
  return "Request failed";
}

async function req<T>(method: string, url: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, { method, headers: body !== undefined ? { "Content-Type": "application/json" } : undefined, body: body !== undefined ? JSON.stringify(body) : undefined });
  } catch {
    throw new ApiError(0, "Cannot reach the ImpactGraph backend. Is it running on http://127.0.0.1:8000 ?");
  }
  if (!res.ok) {
    let detail: unknown = res.statusText;
    try { detail = (await res.json()).detail ?? detail; } catch { /* non-JSON error body */ }
    throw new ApiError(res.status, describe(detail), detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => req<{ status: string; version: string }>("GET", "/health"),
  dataset: () => req<DatasetInfo>("GET", "/api/dataset"),
  graph: () => req<GraphData>("GET", "/api/graph"),
  scenarios: () => req<Scenario[]>("GET", "/api/scenarios"),
  controls: () => req<Control[]>("GET", "/api/controls"),
  reactiveActions: () => req<ReactiveAction[]>("GET", "/api/reactive-actions"),
  runSimulation: (r: SimRequest) => req<SimResult>("POST", "/api/simulations/run", r),
  getSimulation: (id: string) => req<SimResult>("GET", `/api/simulations/${id}`),
  listSimulations: () => req<SimListItem[]>("GET", "/api/simulations"),
  sboms: () => req<SbomListItem[]>("GET", "/api/sboms"),
  sbom: (id: string) => req<SbomRecord>("GET", `/api/sboms/${id}`),
  sbomSamples: () => req<SbomSample[]>("GET", "/api/sboms/samples"),
  uploadSbom: (bom: unknown, application_id: string | null, filename: string) =>
    req<SbomUploadResponse>("POST", "/api/sboms/upload", { bom, application_id, filename }),
  importSample: (name: string, application_id: string | null) => req<SbomUploadResponse>("POST", "/api/sboms/import-sample", { name, application_id }),
  resetImports: () => req<{ removed: string[]; graph: { nodes: number; edges: number } }>("DELETE", "/api/sboms?confirm=true"),
  clearSimulations: () => req<{ cleared: number }>("DELETE", "/api/simulations?confirm=true"),
  deleteSbom: (id: string) => req<{ deleted: string }>("DELETE", `/api/sboms/${id}`),
  compareMitigations: (r: { scenario_id: string; trials: number; seed: number; reactive?: ReactiveCfg | null; preventive_controls?: string[] | null; entry_override?: EntryPoint[] | null; rank_controls?: boolean }) =>
    req<CompareResult>("POST", "/api/mitigations/compare", r),
  explain: (r: ExplainRequest) => req<ExplainResult>("POST", "/api/explain", r),
  mlStatus: () => req<MlStatus>("GET", "/api/ml/models/status"),
  mlTrain: (contamination: number) => req<{ trained: boolean; contamination: number }>("POST", "/api/ml/models/train", { contamination }),
  mlGenerate: (b: { seed: number; windows?: number; attacks: { component_id: string; category: string; intensity?: number }[] }) =>
    req<{ count: number; records: MlRecord[] }>("POST", "/api/ml/telemetry/generate", b),
  mlDetect: (records: MlRecord[]) => req<{ flagged: number; results: MlDetection[] }>("POST", "/api/ml/detect", { records }),
  mlClassify: (records: MlRecord[]) => req<{ results: MlClassification[] }>("POST", "/api/ml/classify", { records }),
  mlAlertsGenerate: (records: MlRecord[], min_confidence: number) => req<{ alerts_created: number; alerts: MlAlert[] }>("POST", "/api/ml/alerts/generate", { records, min_confidence }),
  mlAlerts: () => req<MlAlert[]>("GET", "/api/ml/alerts"),
  mlClearAlerts: () => req<{ cleared: number }>("DELETE", "/api/ml/alerts?confirm=true"),
  mlTrigger: (id: string, b: { confirm: boolean; trials: number; seed: number }) => req<MlTriggerResult>("POST", `/api/ml/alerts/${id}/trigger`, b),
  // public dataset mode (UNSW-NB15)
  publicStatus: () => req<PublicStatus>("GET", "/api/ml/public/status"),
  publicTrain: (contamination: number) => req<{ trained: boolean }>("POST", "/api/ml/public/train", { contamination }),
  publicReplay: (b: { n_flows: number; seed: number; attack_fraction: number | null; min_confidence: number }) => req<PublicReplayResult>("POST", "/api/ml/public/alerts/generate", b),
  publicAlerts: () => req<PublicAlert[]>("GET", "/api/ml/public/alerts"),
  publicClearAlerts: () => req<{ cleared: number }>("DELETE", "/api/ml/public/alerts?confirm=true"),
  publicTrigger: (id: string, b: { confirm: boolean; scenario_id: string; entry_node: string; trials: number; seed: number }) =>
    req<PublicTriggerResult>("POST", `/api/ml/public/alerts/${id}/trigger`, b),
  admissibility: (relationships: string[], nodes: string[] = []) => req<Admissibility>("POST", "/api/mitigations/admissibility", { relationships, nodes }),
};

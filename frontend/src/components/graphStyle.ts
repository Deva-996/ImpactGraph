import type { RelType } from "../api/types";
import { INK } from "../theme";

export const NODE_COLOR: Record<string, string> = {
  external_network: "#7d8792", network_device: "#4682cc", endpoint_group: "#33a182", application: "#8864c0", infrastructure_asset: "#67849d", database: "#ca9d33", vendor: "#d06091", api: "#d5753a", cloud_service: "#3fa8bf", software_dependency: "#8bad42",
};
export const NODE_SHAPE: Record<string, string> = {
  external_network: "vee", network_device: "rectangle", endpoint_group: "ellipse", application: "round-rectangle", infrastructure_asset: "round-octagon",
  database: "barrel", vendor: "diamond", api: "star", cloud_service: "round-tag", software_dependency: "hexagon",
};
export interface EdgeStyle { color: string; line: "solid" | "dashed" | "dotted"; arrow: string; label: string; width: number }
export const EDGE_STYLE: Record<RelType, EdgeStyle> = {
  network_connection: { color: "#697d92", line: "solid", arrow: "triangle", label: "Network connection", width: 1 },
  access: { color: "#3772bb", line: "solid", arrow: "triangle-tee", label: "Access", width: 1.4 },
  authentication: { color: "#bb7400", line: "solid", arrow: "diamond", label: "Authentication", width: 1.4 },
  trust: { color: "#8548ac", line: "dashed", arrow: "circle", label: "Trust", width: 1.4 },
  software_dependency: { color: "#739425", line: "dotted", arrow: "triangle-backcurve", label: "Software dependency (consumer → package)", width: 1.6 },
  service_dependency: { color: "#018d87", line: "dashed", arrow: "vee", label: "Service dependency", width: 1.3 },
  vendor_supplies: { color: "#bb4e7f", line: "dashed", arrow: "square", label: "Vendor supplies", width: 1.4 },
  api_integration: { color: "#cb6620", line: "dotted", arrow: "chevron", label: "API integration", width: 1.6 },
  management: { color: "#c9302d", line: "solid", arrow: "tee", label: "Management", width: 1.3 },
  data_access: { color: "#ab9017", line: "solid", arrow: "triangle-cross", label: "Data access", width: 1.3 },
  hosted_on: { color: "#7c8186", line: "dotted", arrow: "none", label: "Hosted on", width: 1.2 },
};
export const ALL_EDGE_TYPES = Object.keys(EDGE_STYLE) as RelType[];

export function heat(p: number): string { // probability 0..1 -> warm grey to red
  const a = INK.heatLow, b = INK.heatHigh, t = Math.min(1, Math.max(0, p));
  return `rgb(${a.map((x, i) => Math.round(x + (b[i] - x) * Math.pow(t, 0.6))).join(",")})`;
}

/** attack-path highlight: darker than INK.path so it reads on the light canvas */
const PATH = INK.path;
export const CY_STYLE: any[] = [
  { selector: "node", style: { label: "data(label)", color: INK.text, "font-size": 9, "text-valign": "bottom", "text-margin-y": 3, "min-zoomed-font-size": 7,
      "background-color": "data(color)", shape: "data(shape)", width: "mapData(crit, 1, 5, 20, 34)", height: "mapData(crit, 1, 5, 20, 34)", "border-width": 1, "border-color": INK.canvas,
      "text-wrap": "ellipsis", "text-max-width": 90, "text-outline-width": 2, "text-outline-color": INK.canvas } },
  { selector: "node[?ext]", style: { "border-style": "dashed", "border-color": INK.muted, "border-width": 1.6 } },
  { selector: "node[crit >= 5]", style: { "border-width": 3, "border-color": INK.critical, "border-style": "solid", "underlay-color": INK.critical, "underlay-opacity": 0.22, "underlay-padding": 5 } },
  { selector: "node[?isZone]", style: { shape: "round-rectangle", "background-color": INK.zoneFill, "background-opacity": 0.9, "border-width": 1, "border-color": INK.zoneLine, "border-style": "solid",
      label: "data(label)", "text-valign": "top", "text-halign": "center", "text-margin-y": -4, "font-size": 15, color: INK.zoneText, "font-weight": 600, padding: "22px",
      "underlay-opacity": 0, width: "label", height: "label", "text-outline-width": 0, "min-zoomed-font-size": 0, "text-wrap": "none", "text-max-width": 600 } },
  { selector: "node[?isZone][zkind = 'external']", style: { "border-color": INK.extZoneLine, "background-color": INK.extZoneFill } },
  { selector: "edge", style: { width: "data(w)", "line-color": "data(color)", "target-arrow-color": "data(color)", "target-arrow-shape": "data(arrow)", "line-style": "data(line)",
      "curve-style": "bezier", opacity: 0.45, "arrow-scale": 0.7 } },
  { selector: ".hidden", style: { display: "none" } },
  { selector: ".dim", style: { opacity: 0.12 } },
  { selector: "node.dim[!isZone]", style: { "text-opacity": 0.2 } },
  { selector: "edge.nbr", style: { opacity: 0.95, width: 2.2, "z-index": 20 } },
  { selector: "node.nbr", style: { opacity: 1 } },
  { selector: "node.search", style: { "border-width": 4, "border-color": INK.text, "border-style": "solid" } },
  { selector: "node.imported", style: { "border-width": 3.5, "border-color": NODE_COLOR.software_dependency, "border-style": "solid", "underlay-color": NODE_COLOR.software_dependency, "underlay-opacity": 0.3, "underlay-padding": 6 } },
  { selector: "node.heat", style: { "background-color": "data(heatColor)" } },
  { selector: "node.comp", style: { "background-color": INK.danger, "border-color": INK.compBorder, "border-width": 2.5, "border-style": "solid", "underlay-color": INK.danger, "underlay-opacity": 0.35, "underlay-padding": 6, opacity: 1 } },
  { selector: "node.exposed", style: { "background-color": INK.exposed, opacity: 0.95 } },
  { selector: "node.safe", style: { opacity: 0.35 } },
  { selector: "node.entry", style: { "border-color": INK.text, "border-width": 3, "border-style": "double" } },
  { selector: "node.pathnode", style: { "border-color": PATH, "border-width": 4, "border-style": "solid", "underlay-color": PATH, "underlay-opacity": 0.3, "underlay-padding": 6, opacity: 1 } },
  { selector: "edge.pathedge", style: { "line-color": PATH, "target-arrow-color": PATH, width: 3.5, opacity: 1, "z-index": 30 } },
  { selector: "edge.trav", style: { "line-color": INK.danger, "target-arrow-color": INK.danger, opacity: 0.9, width: "data(tw)" } },
  { selector: "edge.cutedge", style: { "line-color": INK.ok, "target-arrow-color": INK.ok, "line-style": "dashed", width: 4, opacity: 1, "z-index": 40 } },
  { selector: "edge.stepedge", style: { "line-color": INK.danger, "target-arrow-color": INK.danger, opacity: 1, width: 3, "z-index": 25 } },
  { selector: ":selected", style: { "overlay-color": INK.accent, "overlay-opacity": 0.25, "overlay-padding": 6 } },
];

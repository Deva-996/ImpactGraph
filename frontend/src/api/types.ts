// Types mirror the FastAPI/Pydantic responses (inspected from the running backend). Only fields the UI reads are typed.
export type NodeType =
  | "external_network" | "network_device" | "endpoint_group" | "application" | "infrastructure_asset"
  | "database" | "vendor" | "api" | "cloud_service" | "software_dependency";

export type RelType =
  | "network_connection" | "access" | "authentication" | "trust" | "software_dependency" | "service_dependency"
  | "vendor_supplies" | "api_integration" | "management" | "data_access" | "hosted_on";

export interface GNode {
  id: string; name: string; type: NodeType; subtype?: string | null; zone: string; criticality: number; description: string;
  attributes: Record<string, unknown>; vulnerabilities: Vulnerability[]; purl?: string | null; version?: string | null;
  ecosystem?: string | null; synthetic: boolean; controls_deployed: string[]; controls_candidate: string[];
}
export interface Vulnerability {
  id: string; title?: string; cvss?: number | null; severity?: string | null; exploit_available?: boolean; patch_available?: boolean; description?: string;
}
export interface GEdge {
  id: string; source: string; target: string; type: RelType; description: string; protocol?: string | null; port?: number | null;
  permission: string; trust_level: number; requires: string[]; essential: boolean; dependency_scope?: string | null;
  assumed_propagation_probability: number; source_zone: string; target_zone: string; crosses_zone: boolean;
  controls_deployed: string[]; controls_candidate: string[]; attributes: Record<string, unknown>;
}
export interface Zone { id: string; name: string; trust_level: number; description: string; kind: string }
export interface GraphData { nodes: GNode[]; edges: GEdge[]; zones: Zone[] }

export interface DatasetInfo {
  metadata: { dataset_id: string; name: string; version: string; synthetic: boolean; description?: string };
  summary: {
    dataset_id: string; dataset_version: string; synthetic: boolean; fingerprint: string; node_count: number; edge_count: number;
    nodes_by_type: Record<string, number>; nodes_by_zone: Record<string, number>; edges_by_type: Record<string, number>;
    cross_zone_edges: number; controls: { deployed: number; candidate: number };
  };
  warnings: unknown[];
}

export interface EntryPoint { node: string; initial_probability: number; rationale?: string }
export interface Scenario {
  id: string; name: string; category: string; description: string; entry_points: EntryPoint[]; target_assets: string[];
  mitre_techniques: string[]; potential_impact: string[]; relevant_control_types: string[];
}
export interface Control {
  id: string; name: string; type: string; category: "preventive" | "detective" | "reactive" | string; deployed: boolean;
  targets_nodes: string[]; targets_zones: string[]; targets_relationships: string[]; assumed_effectiveness: number;
  implementation_cost: number; operational_impact: number; description: string;
}
export interface ReactiveAction {
  id: string; kind: string; name: string; source: string; assumed_effectiveness: number; implementation_cost: number;
  operational_impact: number; targets_nodes: string[]; targets_zones: string[];
}

export interface TriggerCfg { type: "first_compromise" | "critical_asset" | "watched_nodes" | "zone_reached" | "compromise_count"; nodes?: string[]; zones?: string[]; count?: number; critical_threshold?: number }
export interface ReactiveCfg {
  controls?: string[]; detection_delay: number; response_delay: number; isolation_delay: number; containment_effectiveness?: number | null;
  detection_probability: number; trigger: TriggerCfg; affected_nodes?: string[]; affected_relationships?: string[]; preserve_essential?: boolean;
}
export interface SimRequest {
  scenario_id: string; trials: number; seed: number; control_set: "none" | "baseline"; extra_controls: string[];
  blocked_relationships?: string[]; reactive?: ReactiveCfg | null; entry_override?: EntryPoint[] | null; enforce_continuity?: boolean;
  record_trials?: number; top_paths?: number;
}

export interface NodeResult {
  id: string; name: string; type: string; zone: string; criticality: number; is_entry: boolean; compromise_probability: number;
  ci95_low: number; ci95_high: number; impact_weight: number; risk_contribution: number; expected_devices_affected?: number | null;
  mean_hop_depth?: number | null;
}
export interface PathStep { transition: string; edge_id: string; rel_type: string; direction: string; from: string; to: string; hop_probability: number }
export interface PathResult { rank: number; target: string; frequency: number; probability: number; share_of_target_compromises: number; hops: number; nodes: string[]; steps: PathStep[] }
export interface TrialEvent { step: number; node: string; via: { transition: string; from: string; rel_type: string } | null }
export interface SampleTrial { trial: number; compromised_count: number; events: TrialEvent[] }
export interface Stat { mean: number; median: number; min: number; max: number; std?: number; p95?: number }
export interface ZoneResult { zone: string; name: string; nodes: number; expected_compromised: number; probability_any_compromised: number }
export interface ReactiveActionReport {
  id: string; kind: string; name: string; effectiveness: number; scope_nodes: string[]; candidate_relationships: number;
  blocked_relationships: string[]; blocked_transitions: number; kept_for_continuity: { relationship: string; reason: string }[];
  kept_for_continuity_count: number; implementation_cost: number; operational_impact: number;
}
export interface ReactiveReport {
  mode: string; parameters: ReactiveCfg; reference_timeline: { step: number; event: string }[]; actions: ReactiveActionReport[];
  statistics: {
    probability_trigger_occurred: number; probability_detected: number; detection_step: Stat | null; response_step: Stat | null;
    containment_effective_step: Stat | null; components_compromised_before_containment: Stat | null;
    components_compromised_after_containment_effective: Stat | null; components_isolated_by_containment: Stat | null;
  };
  counterfactual_without_containment: {
    expected_compromised_components: number; mean_components_prevented_per_trial: number; trials_with_fewer_compromises: number;
    trials_equal: number; trials_with_more_compromises: number; already_compromised_remain_compromised: boolean; note: string;
  };
  sample_timeline: { trial: number; trigger_step: number; events: { step: number; event: string; node?: string }[] } | null;
  assumptions: string[];
}
export interface Availability {
  definition: string; services_considered: number; essential_services: string[]; expected_services_potentially_affected: number;
  expected_essential_services_potentially_affected: number; expected_essential_services_available_fraction: number;
  probability_any_essential_service_affected: number; expected_critical_dependencies_disrupted: number;
  per_service: { id: string; name: string; criticality: number; p_self_compromised: number; p_dependency_compromised: number; p_potentially_affected: number }[];
  continuity: {
    cut_relationships: number; admissible: boolean; hard_rules_satisfied: number; hard_rules_total: number;
    legitimate_paths_preserved: number; legitimate_paths_total: number; network_cut_fraction: number;
    violations: { rule_id: string; rule: string; reason: string }[]; explanation: string;
  };
}
export interface SimResult {
  simulation_id: string; scenario: { id: string; name: string; category: string; description: string; entry_points: EntryPoint[] };
  config: SimRequest;
  controls: { control_set: string; applied: { id: string; name: string; type: string }[]; ignored: unknown[] };
  summary: {
    trials: number; seed: number; probability_any_entry_compromised: number; expected_compromised_components: number;
    expected_devices_affected: number; probability_reach_critical_asset: number; expected_critical_assets_compromised: number;
    expected_impact_score: number; max_possible_impact_score: number; expected_impact_fraction: number;
    expected_compromised_by_type: Record<string, number>;
    given_attack_started?: {
      trials: number; fraction_of_trials: number; expected_compromised_components: number | null;
      expected_compromised_excluding_entries: number | null; probability_reach_critical_asset: number | null; expected_impact_score: number | null;
    };
  };
  blast_radius: { components_per_trial: Stat; histogram_components: Record<string, number>; zones_reached_per_trial: Stat; max_hop_depth: Stat };
  critical_assets: { threshold: number; probability_any: number; per_asset: Record<string, number>; target_assets: Record<string, number> };
  zones: ZoneResult[]; nodes: NodeResult[]; top_paths: PathResult[]; best_path_per_target: PathResult[];
  visualization: { nodes: unknown[]; edges: { edge_id: string; source: string; target: string; rel_type: string; traversal_frequency: number }[]; sample_trials: SampleTrial[] };
  availability: Availability; reactive: ReactiveReport | null;
  timing: { setup_seconds: number; trials_seconds: number; total_seconds: number; ms_per_trial: number; transitions: number };
  model_notice: string;
}
export interface SimListItem {
  simulation_id: string; scenario_id: string; scenario_name: string; trials: number; seed: number; control_set: string; reactive: boolean;
  extra_controls: number; entry_override: boolean; expected_compromised_components: number; probability_reach_critical_asset: number;
  expected_impact_score: number; total_seconds: number;
}

export interface ImportSummary {
  application: string | null; application_name?: string | null; total_components: number; direct_dependencies: number;
  transitive_dependencies: number; vulnerability_findings: number; new_nodes: number; matched_components: number;
  unattached_components: number; new_relationships: number; existing_relationships_skipped: number; new_node_ids: string[];
  matched_node_ids: string[]; invalid_relationships: Record<string, string>[]; unresolved_components: Record<string, string>[];
  warnings: string[]; note: string;
}
export interface SbomUploadResponse { sbom_id: string; already_imported: boolean; summary: ImportSummary; graph: { nodes: number; edges: number } }
export interface SbomListItem { sbom_id: string; filename: string | null; application_id: string | null; imported_at: string; spec_version: string; summary: ImportSummary }
export interface SbomSample { name: string; suggested_application_id: string | null; spec_version: string; components: number; application: string | null }
export interface SbomVuln { id: string; source?: string | null; title: string; cvss: number | null; severity: string | null; cvss_derived_from_severity: boolean; exploit_available: boolean; patch_available: boolean; description: string }
export interface SbomComponent { key: string; name: string; version: string; purl: string | null; ecosystem: string; licenses: string[]; scope: string; vulnerabilities: SbomVuln[] }
export interface SbomRecord {
  sbom_id: string; filename: string | null; imported_at: string; application_id: string | null; summary: ImportSummary;
  normalized: { spec_version: string; application_name: string | null; application_version: string | null; tools: string[];
    components: SbomComponent[]; edges: { source: string; target: string; scope: string; origin: string }[];
    unresolved_dependencies: Record<string, string>[]; invalid_relationships: Record<string, string>[]; warnings: string[] };
}

export interface StrategyRow {
  strategy: string; description: string; preventive_controls_added: string[]; reactive_actions: string[];
  implementation_cost_units: number; operational_impact_index: number;
  metrics: {
    expected_compromised_components: number; probability_reach_critical_asset: number; expected_impact_score: number; expected_impact_fraction: number;
    blast_radius_mean: number; blast_radius_p95: number; detection_step_mean: number | null; containment_effective_step_mean: number | null;
    components_compromised_before_containment_mean: number | null; probability_detected: number | null;
  };
  service_availability: { expected_services_potentially_affected: number; expected_essential_services_potentially_affected: number; probability_any_essential_service_affected: number; expected_critical_dependencies_disrupted: number };
  essential_service_continuity: { admissible: boolean; hard_rules_satisfied: string; legitimate_paths_preserved_fraction: number; relationships_cut: number; explanation: string };
  relative_risk_reduction_vs_no_mitigation: number; relative_risk_reduction_vs_baseline: number; impact_reduction_vs_baseline: number;
  paired_vs_no_mitigation: { trials_smaller_blast: number; trials_equal: number; trials_larger_blast: number };
  paired_vs_baseline: { trials_smaller_blast: number; trials_equal: number; trials_larger_blast: number };
}
export interface CompareResult {
  scenario_id: string; trials: number; seed: number; strategies: StrategyRow[];
  ranking: { rank: number; strategy: string; residual_expected_impact: number; relative_risk_reduction_vs_no_mitigation: number; implementation_cost_units: number; operational_impact_index: number; pareto_efficient: boolean }[];
  ranking_by_value_for_cost: { rank: number; strategy: string; impact_reduction_vs_baseline: number; cost_units: number; impact_reduction_per_cost_unit: number }[];
  inadmissible_strategies: string[]; ranking_method: string[]; assumptions: string[]; continuity_note: string;
  control_ranking?: { control: string; name: string; type: string; category: string; impact_reduction: number; critical_probability_reduction: number; compromised_components_reduction: number; cost_units: number; operational_impact: number; impact_reduction_per_cost_unit: number | null }[];
}
export interface Admissibility {
  admissible: boolean; violations: { rule_id: string; rule: string; reason: string }[]; network_cut_fraction: number;
  paths_total: number; paths_preserved: number; rules_total: number; rules_satisfied: number; explanation: string;
}

// ---- ML detection (SYNTHETIC telemetry; models trained on synthetic data)
export interface MlRecord { record_id: string; timestamp: string; component_id: string; features: Record<string, number>; synthetic: boolean; synthetic_ground_truth?: string | null }
export interface MlDetection { record_id: string; component_id: string; timestamp: string; anomaly_score: number; anomaly_flag: boolean; node_class: string; top_deviations: { feature: string; z_score_vs_normal_baseline: number }[] }
export interface MlClassification { record_id: string; component_id: string; timestamp: string; predicted_attack_category: string; confidence: number; class_probabilities: Record<string, number> }
export interface MlAlert { alert_id: string; timestamp: string; component_id: string; component_name: string; anomaly_score: number; anomaly_flag: boolean; predicted_attack_category: string; confidence: number; recommended_scenario: string | null; source_model: string; class_probabilities: Record<string, number>; top_deviations: MlDetection["top_deviations"]; trigger_eligible: boolean; trigger_reason: string; status: string; simulation_id: string | null; disclaimer: string }
export interface MlStatus {
  loaded: boolean; trained: boolean; trained_at?: string; contamination?: number; seed?: number; n_train?: number; n_test?: number; features: string[]; classes: string[];
  provenance: { training_data: string; public_datasets_used: string[]; note: string };
  metrics?: { data: string;
    isolation_forest: { precision: number; recall: number; f1: number; roc_auc: number; false_positive_rate: number; flagged_fraction: number; detection_rate_by_class: Record<string, number> };
    random_forest: { accuracy: number; macro_f1: number; per_class: Record<string, { precision: number; recall: number; f1: number; support: number }>; confusion_matrix: { labels: string[]; rows_true_cols_predicted: number[][] } } };
}
export interface MlTriggerResult { alert: MlAlert; simulation_id: string; scenario_id: string; entry_point: { node: string; initial_probability: number }; summary: { expected_compromised_components: number; probability_reach_critical_asset: number; expected_impact_score: number } }

// ---- public dataset ML mode (UNSW-NB15); separate from the synthetic-campus Ml* types
export interface PublicBinaryMetrics { precision: number; recall: number; f1: number; roc_auc: number; false_positive_rate: number; flagged_fraction: number; n_normal: number; n_attack: number }
export interface PublicIfMetrics extends PublicBinaryMetrics { detection_rate_by_category: Record<string, number> }
export interface PublicRfMetrics {
  accuracy: number; macro_f1: number; weighted_f1: number; macro_roc_auc_ovr: number; roc_auc_ovr_by_category: Record<string, number>;
  per_category: Record<string, { precision: number; recall: number; f1: number; support: number }>;
  confusion_matrix: { labels: string[]; rows_true_cols_predicted: number[][] }; binary_attack_vs_normal: PublicBinaryMetrics;
}
export interface PublicMetrics {
  data: string; isolation_forest: PublicIfMetrics; random_forest: PublicRfMetrics;
  deduplicated_test: { note: string; rows_kept: number; rows_removed: number; isolation_forest: PublicIfMetrics; random_forest: PublicRfMetrics };
}
export interface PublicFile { file: string; present: boolean; size_bytes?: number; recorded_sha256: string; sha256?: string; matches_recorded?: boolean }
export interface PublicStatus {
  dataset: string; synthetic: false; data_present: boolean; data_dir: string; categories: string[]; trained: boolean; trained_at?: string; contamination?: number; seed?: number;
  source: { name: string; page: string; files_location: string; licence_note: string; citation: string[] };
  files: Record<string, PublicFile>;
  provenance?: { note: string; dataset: string; download_date_recorded: string; files: Record<string, PublicFile> };
  dataset_summary?: { train_rows: number; test_rows: number; train_class_counts: Record<string, number>; test_class_counts: Record<string, number>; benign_train_rows_for_isolation_forest: number;
    raw_feature_columns: number; excluded_a_priori: string[]; numeric_features_used: number; categorical_features_used: string[]; encoded_feature_count_random_forest: number;
    encoded_feature_count_isolation_forest: number; test_only_category_values: Record<string, string[]>; test_rows_duplicated_in_train: number; sampling: string };
  timing_seconds?: { data_load: number; isolation_forest_train: number; random_forest_train: number; isolation_forest_inference_test: number; random_forest_inference_test: number;
    inference_ms_per_1000_flows: { isolation_forest: number; random_forest: number } };
  hyperparameters?: { tuning: string };
  metrics?: PublicMetrics;
}
export interface PublicAlert {
  alert_id: string; source: string; public_dataset: string; flow_id: number; flow_summary: Record<string, number | string>;
  anomaly_score: number; anomaly_flag: boolean; predicted_category: string; confidence: number; top_probabilities: Record<string, number>; meets_review_threshold: boolean;
  ground_truth_category: string | null; correct: boolean | null; ground_truth_note: string; recommended_scenario: null; trigger_eligible: boolean; trigger_reason: string;
  status: string; simulation_id: string | null; campus_mapping: { scenario_id: string; entry_node: string; chosen_by: string; initial_probability: number } | null; disclaimer: string;
}
export interface PublicReplayResult { flows_replayed: number; true_attack_flows_in_sample: number; alerts_created: number; alerts_correct_category: number; alerts: PublicAlert[]; note: string }
export interface PublicTriggerResult { alert: PublicAlert; simulation_id: string; scenario_id: string; entry_point: { node: string; initial_probability: number };
  summary: { expected_compromised_components: number; probability_reach_critical_asset: number; expected_impact_score: number } }

// ---------------------------------------------------------------- explainability (POST /api/explain)
export interface ExplainRequest {
  scenario_id: string; trials: number; seed: number; control_set: "none" | "baseline"; extra_controls?: string[]; entry_override?: EntryPoint[] | null;
  max_cuts?: number; max_candidates?: number; review_links?: string[] | null;
}
export interface XProtect { node: string; name: string; criticality: number; before: number; after: number }
export interface XEvidence { trials: number; trials_fewer_compromised: number; trials_equal: number; trials_more_compromised: number }
export interface XMetrics { expected_impact: number; probability_reach_critical: number; expected_compromised: number }
export interface XEdge {
  edge_id: string; from: string; to: string; from_name: string; to_name: string; rel_type: string; permission?: string | null;
  protocol?: string | null; port?: number | null; essential: boolean; description: string;
  attack_from: string; attack_to: string; attack_from_name: string; attack_to_name: string; in_practice: string;
}
export interface XHop {
  transition: string; edge_id: string; from: string; to: string; from_name: string; to_name: string; rel_type: string; direction: string; hop_probability: number;
  factors: { p_base: number; p_conditions: number; p_access: number; vulnerability_uplift: number; p_attack: number; controls: string[]; control_reduction: number };
  attribution: { legitimate_access_share: number; vulnerability_share: number };
  vulnerabilities: { id: string; cvss: number; exploit_available: boolean }[]; dominant_factor: string; unprotected: boolean; explanation: string;
}
export interface XPath { target: string; target_name: string; probability: number; share_of_target_compromises: number; nodes: string[]; node_names: string[]; hops: XHop[]; narrative: string }
export interface XLink extends XEdge {
  in_plan: boolean; protects: XProtect[]; paired_evidence: XEvidence; impact_share: number; critical_path_share: number; traversal_share: number;
  solo_cut: XMetrics & { impact_reduction: number; impact_reduction_fraction: number };
  continuity: { admissible: boolean; explanation: string }; status: "candidate" | "rejected_continuity" | "rejected_essential" | "no_effect"; reason: string;
}
export interface XCut extends XEdge {
  order: number; critical_path_share: number; impact_share: number; protects: XProtect[]; paired_evidence: XEvidence;
  solo_cut: XMetrics & { impact_reduction: number; impact_reduction_fraction: number }; marginal_impact_reduction: number; marginal_impact_reduction_fraction: number;
  after_this_cut: XMetrics; leave_one_out_impact_increase: number; explanation: string;
}
export interface ExplainResult {
  scenario: { id: string; name: string; description: string; mitre_techniques: string[] };
  config: { trials: number; seed: number; control_set: string };
  headline: string; baseline: XMetrics;
  why_attack: {
    summary: string[]; trials_reaching_critical: number; attack_paths: XPath[];
    entry_points: { node: string; name: string; type: string; zone: string; initial_probability: number; effective_probability: number; controls: string[]; explanation: string }[];
    unprotected_weak_points: (XEdge & { traversal_share: number; impact_share: number; critical_path_share: number; hop_probability: number; dominant_factor: string; explanation: string })[];
  };
  link_analysis: { ranked_by: string; links: XLink[] };
  recommended_cuts: XCut[];
  after_cuts: XMetrics & {
    impact_reduction_fraction: number; relationships_cut: string[];
    continuity: { admissible: boolean; explanation: string; legitimate_paths_preserved: number; legitimate_paths_total: number; hard_rules_satisfied: number; hard_rules_total: number };
    residual_top_paths: { target: string; target_name: string; probability: number; node_names: string[] }[];
  };
  not_cut: { edge_id: string; from_name: string; to_name: string; reason: string }[];
  review: {
    mode: boolean; links_in_plan: number; used_by_attacker: number; unused_by_attacker: XEdge[];
    not_evaluated: (XEdge & { impact_share: number; critical_path_share: number; traversal_share: number })[]; not_in_plan: XLink[];
  };
  method: string[]; caveats: string[]; model_notice: string;
}

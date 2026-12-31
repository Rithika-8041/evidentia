export type Engine = "baseline" | "evidentia";
export type Severity = "critical" | "high" | "medium" | "low";

export interface Dataset {
  id: number; name: string; kind: "auth_events" | "network_flow"; source: "upload" | "synthetic"; filename: string | null;
  sha256: string | null; raw_count: number; event_count: number; duplicate_count: number; rejected_count: number;
  has_ground_truth: boolean; created_at: string; created_by: string; latest_runs?: Partial<Record<Engine, number>>;
  quality: { column_mapping: Record<string, string>; withheld_label_columns: string[]; missing_values?: Record<string, number>;
    events_with_notes?: number; rejected_examples: { row: number; reason: string }[]; adapter?: string; timezone_policy?: string };
}
export interface EventRow {
  id: number; event_id: string; timestamp: string; username: string | null; source_ip: string | null; destination_ip: string | null;
  event_type: string; resource: string | null; status: string; host: string | null; normalisation_notes: string[];
}
export interface EventPage { total: number; page: number; page_size: number; items: EventRow[]; event_types: string[]; statuses: string[] }
export interface Driver { feature: string; label: string; value: number; effect: number }
export interface Alert {
  id: number; alert_id: string; event_pk: number; rule: string; severity: Severity; confidence: number | null; timestamp: string;
  username: string | null; explanation: string;
  details: { rules?: string[]; ml_score?: number | null; rule_score?: number; ml_drivers?: Driver[]; related_events?: string[] };
}
export interface Run {
  id: number; dataset_id: number; engine: Engine; alert_count: number; incident_count: number; suppressed_count: number;
  processing_ms: number; stage_ms: Record<string, number>; created_at: string; input_hash: string; event_count: number;
}
export interface IncidentSummary {
  id: number; incident_id: string; title: string; pattern: string; severity: Severity; confidence: number | null; suppressed: boolean;
  status: string; started_at: string; ended_at: string; event_count: number; accounts: string[]; ips: string[]; hosts: string[]; resources: string[];
}
export interface Statement { text: string; events: string[]; kind?: string }
export interface IncidentEvent extends EventRow { role: "alerted" | "context"; score: number | null; alerts: Alert[] }
export interface Link { id: number; source_pk: number; target_pk: number; source_event: string; target_event: string; score: number; factors: Record<string, number>; explanation: string }
export interface Note { id: number; author: string; body: string; created_at: string }
export interface IncidentDetail extends IncidentSummary {
  engine: Engine; dataset_id: number; dataset_name: string; reasons: string[]; facts: Statement[]; interpretations: Statement[];
  unknowns: string[]; next_steps: string[]; events: IncidentEvent[]; links: Link[]; notes: Note[]; suggested_questions: string[];
}
export interface EventDetail extends EventRow {
  original: { row_number: number; content: Record<string, unknown>; source_file: string; file_sha256: string | null } | null;
  original_restricted: boolean;
  findings: { engine: Engine; alerts: Alert[]; incidents: { id: number; incident_id: string; title: string; suppressed: boolean }[] }[];
}
export interface Dashboard {
  dataset: Dataset; engine: Engine; run: Run | null; total_events: number; normal_events: number | null; suspicious_events: number | null;
  incidents: number | null; alerts_by_severity: Record<Severity, number> | null; incidents_by_severity: Record<Severity, number> | null;
  recent: IncidentSummary[]; activity: { day: string; events: number; suspicious: number | null }[];
}
export interface Answer {
  question: string; lead: string; facts: Statement[]; interpretations: Statement[]; unknowns: string[]; next_steps: string[]; provider: string;
  fallback_reason: string | null; verification: { removed_statements: number; reasons: string[] };
  citations: { event_id: string; event_pk: number; summary: string; in_incident: boolean }[];
}
type Score = number | null;
export interface Metrics {
  detection: Record<"precision" | "recall" | "f1" | "alert_precision" | "alert_recall" | "alert_f1", Score>;
  confusion: Record<"tp" | "fp" | "fn" | "tn", number>;
  incidents: { true_total: number; predicted_total: number; correct: number; partial: number; missed: number; false_positive: number;
    ambiguous_only: number; merged: number; precision: Score; recall: Score; f1: Score };
  grouping: { precision: Score; recall: Score; f1: Score };
  pairwise: { precision: Score; recall: Score; f1: Score; correct_pairs: number; predicted_pairs: number; true_pairs: number };
  correlated_events: number; ambiguous: { events: number; in_incidents: number }; benign_anomalies: { events: number; in_incidents: number };
  by_scenario: Record<string, { label: string; events: number; events_in_incidents: number; incidents: number; correct: number; partial: number; missed: number }>;
}
export interface IncidentRef { id: number; incident_id: string; title: string; severity: Severity; suppressed: boolean; event_count: number }
export interface ListedIncident extends IncidentRef { kind?: "malicious" | "ambiguous" | "false_positive"; merged?: boolean; scenario_types?: string[] }
export interface EngineOutcome {
  run_id: number; alerts: number; alerted_events: number; incidents: number; suppressed: number; processing_ms: number; stage_ms: Record<string, number>;
  metrics: Metrics | null; incident_list: ListedIncident[];
}
export interface AttackCase { scenario_id: string; scenario_type: string; events: number;
  baseline: { state: string; events_found: number; overlap: number; incidents: IncidentRef[] };
  evidentia: { state: string; events_found: number; overlap: number; incidents: IncidentRef[] } }
export interface OtherCase { label: string; scenario_type: string; scenario_id: string; events: number; event_ids: string[];
  baseline: { state: string; incidents: IncidentRef[] }; evidentia: { state: string; incidents: IncidentRef[] } }
export interface Comparison {
  dataset_name: string; input_hash: string; event_count: number; labelled_events: number; iou_threshold: number;
  engines: Record<Engine, EngineOutcome>; agreement: { both: number; only_baseline: number; only_evidentia: number };
  attack_cases?: AttackCase[]; other_cases?: OtherCase[];
  event_differences: { event_pk: number; event_id: string; timestamp: string; username: string | null; event_type: string; status: string;
    flagged_by: Engine; label: string | null; scenario_type: string | null; incident: IncidentRef }[];
}
export interface FlowAnalysis {
  train_flows: number; test_flows: number; attack_share: number; caveats: string[];
  models: Record<string, { precision: number; recall: number; f1: number; confusion: Record<"tp" | "fp" | "fn" | "tn", number> }>;
  feature_importance: { feature: string; importance: number }[]; by_category: { category: string; test_flows: number; flagged: number }[];
}
export interface ReportRow { id: number; incident_pk: number; incident_id: string; title: string; severity: Severity; dataset_name: string; created_at: string; created_by: string }
export interface CaseRow { id: number; name: string; summary: string; created_at: string; severities: Record<Severity, number> }
export interface CaseIncident {
  id: number; incident_id: string; title: string; severity: Severity; started_at: string; ended_at: string; event_count: number; accounts: string[]; ips: string[];
  facts: Statement[]; interpretations: Statement[]; unknowns: string[]; next_steps: string[];
  evidence: { event_id: string; timestamp: string; username: string | null; source_ip: string | null; event_type: string; status: string; file: string; row: number; original: Record<string, unknown>; why: string | null }[];
}
export interface CaseReport extends CaseRow {
  created_by: string; events: number; accounts: number; incident_total: number; not_escalated: number; synthetic: boolean; period: { from: string; to: string } | null;
  files: { name: string; used: boolean; message: string }[]; incidents: CaseIncident[]; limitations: string[];
  traffic: { file: string; format: string; flows: number; train_flows: number; test_flows: number; f1: number; confusion: Record<"tp" | "fp" | "fn" | "tn", number>; by_category: { category: string; test_flows: number; flagged: number }[] }[];
}

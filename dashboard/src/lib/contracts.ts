// TypeScript mirror of docs/06-contracts.md (snake_case on the wire).
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type IncidentStatus =
  | "new" | "investigating" | "awaiting_approval" | "contained" | "resolved" | "false_positive";
export type Verdict = "malicious" | "suspicious" | "benign" | "inconclusive";
export type ActionType = "kill_process" | "block_connection" | "quarantine_file" | "remove_persistence";
export type ActionStatus =
  | "proposed" | "approved" | "rejected" | "sent" | "succeeded" | "failed"
  | "undo_requested" | "undone" | "undo_failed";
export type StepKind =
  | "plan" | "tool_call" | "tool_result" | "hypothesis" | "validation" | "verification"
  | "report" | "info" | "error";
export type EventType =
  | "process_start" | "process_end" | "network_connect" | "dns_query" | "file_create"
  | "file_delete" | "file_access" | "registry_set";
export type NodeType = "host" | "process" | "file" | "ip" | "domain" | "registry" | "user";
export type EdgeType = "spawned" | "accessed" | "created" | "deleted" | "connected" | "resolved" | "modified";

export interface NormalizedEvent {
  event_id: string; host_id: string; ts: string; source: string; source_event_id: number;
  record_id: number; event_type: EventType; process_guid: string | null; pid: number | null;
  image: string | null; command_line: string | null; user: string | null;
  integrity_level: string | null; parent_process_guid: string | null; parent_pid: number | null;
  parent_image: string | null; parent_command_line: string | null; target_path: string | null;
  registry_value: string | null; dst_ip: string | null; dst_port: number | null;
  dst_hostname: string | null; protocol: string | null; dns_query: string | null;
  dns_results: string | null; sha256: string | null; tags: string[]; raw: Record<string, unknown>;
}
export interface Alert {
  alert_id: string; host_id: string; rule_id: string; rule_name: string; severity: Severity;
  ts: string; title: string; description: string; mitre: string[]; trigger_event_ids: string[];
  process_guid: string | null; incident_id: string | null;
}
export interface Host {
  host_id: string; hostname: string; label: string; os_version: string; ip: string;
  agent_version: string; first_seen: string; last_seen: string; status: "online" | "offline";
  open_incidents: number; max_severity: Severity | null;
}
export interface Incident {
  incident_id: string; number: string; host_id: string; host_label: string; title: string;
  severity: Severity; status: IncidentStatus; verdict: Verdict | null; confidence: number | null;
  summary: string | null; primary_process_guid: string | null; alert_count: number;
  first_seen: string; last_seen: string; created_at: string; updated_at: string;
  report_id: string | null;
}
export interface InvestigationStep {
  step_id: string; incident_id: string; seq: number; ts: string; kind: StepKind; title: string;
  content: string; data: Record<string, unknown>;
}
export interface ActionTarget {
  kind: "process" | "connection" | "file" | "registry"; pid: number | null;
  process_guid: string | null; image: string | null; ip: string | null; port: number | null;
  path: string | null; sha256: string | null; registry_key: string | null; value_name: string | null;
}
export interface Action {
  action_id: string; incident_id: string; host_id: string; action_type: ActionType;
  target: ActionTarget; reason: string; risk: string; reversible: boolean;
  evidence_event_ids: string[]; status: ActionStatus; created_at: string;
  decided_at: string | null; decided_by: string | null; executed_at: string | null;
  result_message: string | null; undo_data: Record<string, unknown> | null;
}
export interface IncidentDetail extends Incident { alerts: Alert[]; actions: Action[] }
export interface Finding {
  finding_id: string; claim: string; type: "confirmed" | "hypothesis";
  evidence_event_ids: string[]; mitre: string[];
}
export interface Report {
  report_id: string; incident_id: string; created_at: string; mode: "ai" | "rules_only";
  model: string | null; verdict: Verdict; confidence: number; title: string;
  executive_summary: string; technical_summary: string;
  timeline: { ts: string; event_id: string; description: string }[];
  findings: Finding[];
  affected_assets: {
    hosts: string[]; processes: { process_guid: string | null; pid: number | null; image: string | null }[];
    files: string[]; ips: string[]; registry: string[]; accounts: string[];
  };
  alternative_explanations: { explanation: string; assessment: string; evidence_event_ids: string[] }[];
  missing_evidence: string[];
  recommended_actions: unknown[];
  user_guidance: string[];
  verification: {
    performed: boolean; agrees: boolean | null; issues: string[];
    confidence_before: number | null; confidence_after: number | null;
  };
  validation_notes: string[];
  usage: { input_tokens: number; output_tokens: number; llm_calls: number; duration_s: number };
}
export interface GraphNode {
  id: string; type: NodeType; label: string; severity: Severity | null; event_ids: string[];
  data: Record<string, unknown>;
}
export interface GraphEdge { id: string; source: string; target: string; type: EdgeType; ts: string; event_id: string }
export interface IncidentGraph { nodes: GraphNode[]; edges: GraphEdge[] }
export interface TimelineEntry {
  ts: string; event_id: string; event_type: EventType; summary: string; severity: Severity | null;
  rule_ids: string[]; in_report: boolean;
}
export interface Page<T> { items: T[]; total: number; page: number; page_size: number }
export interface Overview {
  hosts_total: number; hosts_online: number; incidents_open: number;
  incidents_by_severity: Record<Severity, number>; actions_pending: number;
  mean_time_to_report_s: number | null; recent_incidents: Incident[];
}
export interface Health {
  status: "ok"; llm_provider: string; llm_available: boolean; db: string; version: string;
}
export interface WsMessage { type: string; ts: string; data: Record<string, unknown> }
